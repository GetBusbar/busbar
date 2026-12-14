// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook runtime (Stage-2 Subsystem 2b): executes `KindCode::Hook` plugins at
//! `POINT_ROUTE` (ordering/scoring/gates), `STAGE_SEND` (pre-send gates & taps),
//! `STAGE_OUTPUT` (response gates & taps), and `POINT_NOTIFY` (post-exchange taps).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use busbar_config::{HookChildDispatch, HookDef, HookGrant, HookOnError, HookStage, Settled};
use busbar_errors::Refusal;
use busbar_host::carriers::{Request, Respond};
use busbar_host::egress::Accept;
use busbar_host::kinds::Hook;
use busbar_host::needs::{Answer, ChildDispatch, Opening};
use busbar_host::Image;
use busbar_plugin_sdk::fail::fact::{PJ_END_USER, PJ_STREAM, PJ_TEXT_COMPLETE, PJ_TOTAL_CHARS};
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::hook as h;
use busbar_plugin_sdk::host_side::codec::hook::{self as hcodec, ViewFact as Vf};
use busbar_plugin_sdk::host_side::needs::NeedErr;
use busbar_plugin_sdk::host_side::Caller;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport as t;

const BOOT_FATAL: u16 = 9007;
const TAP_QUEUE_CAP: usize = 4096;

/// Refusal decided by a hook gate (`VERB_REJECT` or fail-closed error).
#[derive(Clone, Debug)]
pub struct HookReject {
    pub status: u16,
    pub message: String,
    pub hook: Option<String>,
}

fn reject(hook: Option<&str>, status: u16, message: impl Into<String>) -> HookReject {
    let clamped = if (400..=599).contains(&status) {
        status
    } else {
        403
    };
    HookReject {
        status: clamped,
        message: message.into(),
        hook: hook.map(str::to_owned),
    }
}

const POLICY_REFUSED_MSG: &str = "the request was refused by policy";

/// Per-unit inputs for `POINT_ROUTE` (`HookRuntime::rank_route`).
pub struct RouteView<'a> {
    pub candidates: &'a [hcodec::CandidateIn<'a>],
    pub signals: &'a [(u32, Vf<'a>)],
    pub content: Option<(&'a [u8], Option<&'a str>)>,
    pub project_facts: &'a [(u32, ProjectFact)],
    pub project_fields: &'a [(String, String)],
    pub child: Option<ChildContext<'a>>,
    pub skip_gates: Option<&'a [&'a str]>,
}

/// Owned projection fact emitted by a plane under `RQ_PROJECT`.
#[derive(Clone, Debug)]
pub enum ProjectFact {
    U(u64),
    Text(String),
}

/// Per-unit caller context enabling `op::CHILD` dispatch from a route hook.
#[derive(Clone, Copy)]
pub struct ChildContext<'a> {
    pub node: &'a crate::pipeline::Node,
    pub key: Option<&'a str>,
    pub group: Option<&'a str>,
    pub subject: Option<&'a str>,
}

#[derive(Clone, Debug)]
struct BoundHook {
    name: String,
    hook: Arc<Hook>,
    on_error: HookOnError,
    timeout: Duration,
    grant: HookGrant,
    output_overlap_bytes: usize,
    expose_message: bool,
    global: bool,
    child_dispatch: Option<Arc<HookChildDispatch>>,
}

fn is_active(bound: &BoundHook, attached: &[&str]) -> bool {
    bound.global || attached.iter().any(|&name| name == bound.name)
}

struct TapJob {
    hook: Arc<Hook>,
    point: u32,
    view: Vec<u8>,
    timeout: Duration,
}

/// Process-level hook runtime attached to each `Serving`.
#[derive(Debug, Default)]
pub struct HookRuntime {
    word_hooks: HashMap<Box<str>, Arc<Hook>>,
    route_gates: Vec<BoundHook>,
    send_gates: Vec<BoundHook>,
    send_taps: Vec<BoundHook>,
    output_gates: Vec<BoundHook>,
    output_taps: Vec<BoundHook>,
    notify_taps: Vec<BoundHook>,
    tap_tx: Option<tokio::sync::mpsc::Sender<TapJob>>,
}

fn find_hook_image<'a>(images: &'a [Image], module: &str) -> Option<&'a Image> {
    images
        .iter()
        .find(|img| img.kind == KindCode::Hook && img.answers_to(module))
}

fn spawn_tap_worker() -> tokio::sync::mpsc::Sender<TapJob> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<TapJob>(TAP_QUEUE_CAP);
    let _ = crate::export::spawn_rt("busbar-hook-taps".into(), async move {
        while let Some(job) = rx.recv().await {
            let _ = job.hook.call(job.point, &job.view, job.timeout).await;
        }
    });
    tx
}

fn grant_u64(grant: HookGrant) -> u64 {
    match grant {
        HookGrant::Rw => h::GRANT_RW,
        HookGrant::Ro | HookGrant::None => h::GRANT_RO,
    }
}

fn encode_view_bytes(hv: &hcodec::HookView<'_>, prior_tail: Option<&[u8]>) -> Option<Vec<u8>> {
    let mut view = Reply::new();
    hcodec::encode_view(&mut view, hv).ok()?;
    if let Some(tail) = prior_tail {
        hcodec::encode_prior_tail(&mut view, tail).ok()?;
    }
    Some(view.as_bytes().to_vec())
}

fn apply_order(eligible: &mut Vec<usize>, orig: &[usize], order: &[u32]) {
    if order.is_empty() {
        return;
    }
    let mut reordered = Vec::with_capacity(eligible.len());
    for &idx in order {
        let Ok(pos) = usize::try_from(idx) else {
            continue;
        };
        if let Some(&member_at) = orig.get(pos) {
            if eligible.contains(&member_at) && !reordered.contains(&member_at) {
                reordered.push(member_at);
            }
        }
    }
    for &member_at in eligible.iter() {
        if !reordered.contains(&member_at) {
            reordered.push(member_at);
        }
    }
    *eligible = reordered;
}

impl HookRuntime {
    /// `--validate` check over configured `hooks.<name>` definitions (image admission, dry-run CHECK,
    /// and revision/points validation for `STAGE_SEND`/`STAGE_OUTPUT`).
    #[must_use]
    pub fn check(images: &[Image], settled: &Settled) -> Vec<String> {
        let mut refusals = Vec::new();
        for def in settled.hooks() {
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
                    if def.stages.contains(&HookStage::Send)
                        || def.stages.contains(&HookStage::Output)
                    {
                        hcodec::bind_send_output(meta.points, meta.revision, def.tap)
                            .map_err(|err| format!("cannot bind at send/output stage: {err:?}"))?;
                    }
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

    /// Opens linked `D_WORD` routing hooks plus every operator-configured `hooks.<name>`.
    ///
    /// # Errors
    /// Returns a [`Refusal`] when a configured hook image is missing, fails secret binding, or refuses to open.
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
            if meta.words.is_empty() {
                continue;
            }
            let Ok(opened) = Hook::open(img, img.alias.as_ref(), b"{}", opening, Accept::default())
            else {
                continue;
            };
            let opened = Arc::new(opened);
            for w in &meta.words {
                rt.word_hooks.insert(w.clone(), Arc::clone(&opened));
            }
        }

        for def in settled.hooks() {
            let bound = Self::open_def(images, &def, opening, custody)?;
            for w in &bound.hook.meta().words {
                rt.word_hooks.insert(w.clone(), Arc::clone(&bound.hook));
            }
            let stages = if def.stages.is_empty() {
                if def.tap {
                    vec![HookStage::Notify]
                } else if def.grant == HookGrant::Rw
                    && bound.hook.validate_send_output(false).is_ok()
                {
                    vec![HookStage::Route, HookStage::Send]
                } else {
                    vec![HookStage::Route]
                }
            } else {
                def.stages.clone()
            };
            for stage in stages {
                let dst = match (stage, def.tap) {
                    (HookStage::Route, false) => &mut rt.route_gates,
                    (HookStage::Send, false) => &mut rt.send_gates,
                    (HookStage::Send, true) => &mut rt.send_taps,
                    (HookStage::Output, false) => &mut rt.output_gates,
                    (HookStage::Output, true) => &mut rt.output_taps,
                    (HookStage::Notify, _) | (HookStage::Route, true) => &mut rt.notify_taps,
                };
                dst.push(bound.clone());
            }
        }

        let has_taps =
            !rt.send_taps.is_empty() || !rt.output_taps.is_empty() || !rt.notify_taps.is_empty();
        rt.tap_tx = has_taps.then(spawn_tap_worker);
        Ok(rt)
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
        let hook = Arc::new(Hook::open(
            img,
            &def.name,
            bound_json.as_bytes(),
            &held,
            Accept(def.accept),
        )?);
        if def.stages.contains(&HookStage::Send) || def.stages.contains(&HookStage::Output) {
            hook.validate_send_output(def.tap).map_err(|err| {
                Refusal::new(
                    BOOT_FATAL,
                    format!(
                        "hooks.{}: cannot bind at send/output stage: {err:?}",
                        def.name
                    ),
                )
            })?;
        }
        Ok(BoundHook {
            name: def.name.clone(),
            hook,
            on_error: def.on_error,
            timeout: Duration::from_millis(def.timeout_ms),
            grant: def.grant,
            output_overlap_bytes: def.output_overlap_bytes,
            expose_message: def.expose_message,
            global: def.global,
            child_dispatch: def.child_dispatch.clone().map(Arc::new),
        })
    }

    #[must_use]
    pub fn has_route_work(&self, strategy: Option<&str>, attached: &[&str]) -> bool {
        self.route_gates.iter().any(|b| is_active(b, attached))
            || strategy.is_some_and(|w| self.word_hooks.contains_key(w))
            || attached.iter().any(|&w| self.word_hooks.contains_key(w))
    }

    /// Whether any route gate (global, section, or any entry/set) requests request-body projection (`RQ_PROJECT`).
    #[must_use]
    pub fn has_project_work(&self, attached: &[&str]) -> bool {
        self.route_gates
            .iter()
            .any(|b| is_active(b, attached) && b.grant != HookGrant::None)
    }

    #[must_use]
    pub fn has_send_work(&self, attached: &[&str]) -> bool {
        self.send_gates.iter().any(|b| is_active(b, attached))
            || self.send_taps.iter().any(|b| is_active(b, attached))
    }

    #[must_use]
    pub fn has_output_work(&self, attached: &[&str]) -> bool {
        self.output_gates.iter().any(|b| is_active(b, attached))
            || self.output_taps.iter().any(|b| is_active(b, attached))
    }

    #[must_use]
    pub fn has_notify_work(&self, attached: &[&str]) -> bool {
        self.notify_taps.iter().any(|b| is_active(b, attached))
    }

    #[must_use]
    pub fn max_output_overlap(&self, attached: &[&str]) -> usize {
        self.output_gates
            .iter()
            .filter(|b| is_active(b, attached))
            .map(|h| h.output_overlap_bytes)
            .max()
            .unwrap_or(0)
    }

    /// Point 1 (`POINT_ROUTE`): invokes matching `D_WORD` strategy hook and any attached route gates.
    ///
    /// # Errors
    /// Returns [`HookReject`] if a route gate vetoes the request or fails closed.
    pub async fn rank_route(
        &self,
        (strategy, attached): (Option<&str>, &[&str]),
        members: &[crate::snapshot::Member],
        rv: &RouteView<'_>,
        eligible: &mut Vec<usize>,
    ) -> Result<(), HookReject> {
        let orig_eligible = eligible.clone();
        let hv = hook_view(rv.signals, rv.candidates, None, None);
        let Some(base_view) = encode_view_bytes(&hv, None) else {
            return if let Some(b) = self.route_gates.iter().find(|b| {
                is_active(b, attached)
                    && !rv.skip_gates.is_some_and(|ran| is_active(b, ran))
                    && b.on_error == HookOnError::FailClosed
            }) {
                Err(reject(
                    Some(&b.name),
                    503,
                    "route gate view encoding failed",
                ))
            } else {
                Ok(())
            };
        };
        let word = strategy.or_else(|| {
            attached.iter().copied().find(|&w| {
                self.word_hooks.contains_key(w) && !self.route_gates.iter().any(|b| b.name == w)
            })
        });
        if let Some(word) = word {
            if let Some(hook) = self.word_hooks.get(word) {
                let mut sigs = rv.signals.to_vec();
                sigs.push((h::S_ROUTING_POLICY, Vf::Text(word)));
                let whv = hcodec::HookView {
                    signals: &sigs,
                    ..hv
                };
                let fail_closed = self
                    .route_gates
                    .iter()
                    .find(|b| b.name == word)
                    .is_some_and(|b| b.on_error == HookOnError::FailClosed);
                match encode_view_bytes(&whv, None) {
                    Some(wview) => match hook
                        .call(h::POINT_ROUTE, &wview, Duration::from_secs(2))
                        .await
                    {
                        Ok(outcome) => Self::apply_route_outcome(
                            Some(word),
                            false,
                            &outcome,
                            members,
                            &orig_eligible,
                            eligible,
                        )?,
                        Err(why) if fail_closed => return Err(reject(Some(word), 503, why)),
                        Err(_) => {}
                    },
                    None if fail_closed => {
                        return Err(reject(
                            Some(word),
                            503,
                            "strategy hook view encoding failed",
                        ))
                    }
                    None => {}
                }
            }
        }
        for bound in self.route_gates.iter().filter(|b| {
            is_active(b, attached) && !rv.skip_gates.is_some_and(|ran| is_active(b, ran))
        }) {
            let content_slice = (bound.grant != HookGrant::None)
                .then_some(rv.content)
                .flatten()
                .filter(|(b, _)| !b.is_empty());
            let has_content = content_slice.is_some();
            let custom_view =
                if has_content || !rv.project_facts.is_empty() || !rv.project_fields.is_empty() {
                    let mut sigs = rv.signals.to_vec();
                    let mut fields: Vec<(&str, Vf<'_>)> = Vec::new();
                    for (key, val) in rv.project_facts {
                        if *key == PJ_END_USER || (*key == PJ_TEXT_COMPLETE && !has_content) {
                            continue;
                        }
                        let vf = match val {
                            ProjectFact::U(n) => Vf::U(*n),
                            ProjectFact::Text(s) => Vf::Text(s.as_str()),
                        };
                        sigs.push((*key, vf));
                        let fname = match *key {
                            PJ_TOTAL_CHARS => Some("total_chars"),
                            PJ_STREAM => Some("stream"),
                            PJ_TEXT_COMPLETE => Some("request_text_complete"),
                            _ => None,
                        };
                        if let Some(name) = fname {
                            if !rv.project_fields.iter().any(|(n, _)| n == name) {
                                fields.push((name, vf));
                            }
                        }
                    }
                    for (name, val) in rv.project_fields {
                        if name != "end_user" && (name != "request_text_complete" || has_content) {
                            fields.push((name.as_str(), Vf::Text(val.as_str())));
                        }
                    }
                    let (conversation, content_type) =
                        content_slice.map_or((None, None), |(b, ct)| (Some(b), ct));
                    let bhv = hcodec::HookView {
                        signals: &sigs,
                        fields: &fields,
                        conversation,
                        content_type,
                        ..hv
                    };
                    match encode_view_bytes(&bhv, None) {
                        Some(v) => Some(v),
                        None if bound.on_error == HookOnError::FailClosed => {
                            return Err(reject(
                                Some(&bound.name),
                                503,
                                "route gate view encoding failed",
                            ));
                        }
                        None => continue,
                    }
                } else {
                    None
                };
            let view = custom_view.as_deref().unwrap_or(&base_view);
            let runner: Option<Arc<dyn ChildDispatch>> =
                bound.child_dispatch.as_ref().zip(rv.child).map(|(g, ctx)| {
                    Arc::new(HookChildRunner::new(&bound.name, Arc::clone(g), ctx)) as _
                });
            let call_out = bound
                .hook
                .call_with_child(h::POINT_ROUTE, view, bound.timeout, runner)
                .await;
            match call_out {
                Ok(out) => Self::apply_route_outcome(
                    Some(&bound.name),
                    bound.expose_message,
                    &out,
                    members,
                    &orig_eligible,
                    eligible,
                )?,
                Err(why) if bound.on_error == HookOnError::FailClosed => {
                    return Err(reject(Some(&bound.name), 503, why));
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    /// Point 2 (`POINT_REWRITE`): runs attached `rw` hooks that declare `POINT_REWRITE` over the plane's
    /// projected content/conversation document and returns the rewritten bytes when any hook rewrote it.
    ///
    /// # Errors
    /// Returns [`HookReject`] if a rewrite gate vetoes the request or fails closed.
    pub async fn rewrite_request(
        &self,
        attached: &[&str],
        signals: &[(u32, Vf<'_>)],
        doc: &[u8],
        content_type: Option<&str>,
    ) -> Result<Option<Vec<u8>>, HookReject> {
        let mut current = doc.to_vec();
        let mut changed = false;
        for bound in self.route_gates.iter().filter(|b| {
            is_active(b, attached)
                && b.grant == HookGrant::Rw
                && (b.hook.meta().points & (1 << h::POINT_REWRITE) != 0)
        }) {
            let hv = hook_view(signals, &[], Some(&current), content_type);
            let Some(view) = encode_view_bytes(&hv, None) else {
                if bound.on_error == HookOnError::FailClosed {
                    return Err(reject(
                        Some(&bound.name),
                        503,
                        "rewrite gate view encoding failed",
                    ));
                }
                continue;
            };
            match bound
                .hook
                .call(h::POINT_REWRITE, &view, bound.timeout)
                .await
            {
                Ok(out) if out.verb == h::VERB_REJECT => {
                    let msg = if bound.expose_message {
                        out.message.unwrap_or_else(|| POLICY_REFUSED_MSG.into())
                    } else {
                        POLICY_REFUSED_MSG.into()
                    };
                    return Err(reject(
                        Some(&bound.name),
                        out.reject_status.unwrap_or(403),
                        msg,
                    ));
                }
                Ok(out) if out.verb == h::VERB_REWRITE => {
                    if let Some(next) = out.rewrite {
                        current = next;
                        changed = true;
                    }
                }
                Ok(_) => {}
                Err(why) if bound.on_error == HookOnError::FailClosed => {
                    return Err(reject(Some(&bound.name), 503, why));
                }
                Err(_) => {}
            }
        }
        Ok(changed.then_some(current))
    }

    fn apply_route_outcome(
        hook: Option<&str>,
        expose_message: bool,
        outcome: &busbar_host::kinds::HookOutcome,
        members: &[crate::snapshot::Member],
        orig: &[usize],
        eligible: &mut Vec<usize>,
    ) -> Result<(), HookReject> {
        match outcome.verb {
            h::VERB_PREFER | h::VERB_PRIORITIZE => apply_order(eligible, orig, &outcome.order),
            h::VERB_RESTRICT => eligible.retain(|&at| {
                members
                    .get(at)
                    .is_some_and(|m| outcome.restrict.iter().any(|r| r.as_ref() == m.name))
            }),
            h::VERB_REJECT => {
                let msg = if expose_message {
                    outcome
                        .message
                        .clone()
                        .unwrap_or_else(|| POLICY_REFUSED_MSG.into())
                } else {
                    POLICY_REFUSED_MSG.into()
                };
                return Err(reject(hook, outcome.reject_status.unwrap_or(403), msg));
            }
            _ => {}
        }
        Ok(())
    }

    async fn run_content_gate(
        bound: &BoundHook,
        sigs: &[(u32, Vf<'_>)],
        wire_format: &str,
        body: &mut Vec<u8>,
        prior_tail: Option<&[u8]>,
        stage: &str,
    ) -> Result<bool, HookReject> {
        let granted = bound.grant != HookGrant::None;
        let mime = if wire_format.contains('/') {
            wire_format
        } else {
            "application/json"
        };
        let hv = hook_view(sigs, &[], granted.then_some(body.as_slice()), Some(mime));
        let fail_closed = stage == "output" || bound.on_error == HookOnError::FailClosed;
        let Some(view) = encode_view_bytes(&hv, granted.then_some(prior_tail).flatten()) else {
            return if fail_closed {
                Err(reject(
                    Some(&bound.name),
                    503,
                    format!("{stage} gate view exceeded limit"),
                ))
            } else {
                Ok(false)
            };
        };
        match bound.hook.call(h::POINT_ROUTE, &view, bound.timeout).await {
            Ok(out) if out.verb == h::VERB_REJECT => Err(reject(
                Some(&bound.name),
                out.reject_status.unwrap_or(403),
                if bound.expose_message {
                    out.message.unwrap_or_else(|| POLICY_REFUSED_MSG.into())
                } else {
                    POLICY_REFUSED_MSG.into()
                },
            )),
            Ok(out) if out.verb == h::VERB_REWRITE => {
                if stage == "output" || bound.grant != HookGrant::Rw {
                    return Err(reject(
                        Some(&bound.name),
                        500,
                        format!("{stage} hook rewrite is not permitted"),
                    ));
                }
                Ok(out.rewrite.map(|next| *body = next).is_some())
            }
            Ok(_) => Ok(false),
            Err(why) if fail_closed => Err(reject(Some(&bound.name), 503, why)),
            Err(_) => Ok(false),
        }
    }

    /// Point 2 (`STAGE_SEND`): inline send gates (fail-closed by default, `GRANT_RO` rewrite refusal)
    /// and fire-and-forget send taps. Returns `true` if `body` was rewritten.
    ///
    /// # Errors
    /// Returns [`HookReject`] if a send gate vetoes the request, attempts an unauthorized rewrite, or fails closed.
    pub async fn gate_send(
        &self,
        attached: &[&str],
        method: &str,
        path: &str,
        wire_format: &str,
        body: &mut Vec<u8>,
        resend: bool,
    ) -> Result<bool, HookReject> {
        let mut rewritten = false;
        for bound in self.send_gates.iter().filter(|b| is_active(b, attached)) {
            let ms = u64::try_from(bound.timeout.as_millis()).unwrap_or(5000);
            let mut sigs = vec![
                (h::S_STAGE, Vf::U(h::STAGE_SEND)),
                (h::S_GRANT, Vf::U(grant_u64(bound.grant))),
                (h::S_WIRE_FORMAT, Vf::Text(wire_format)),
                (h::S_METHOD, Vf::Text(method)),
                (h::S_PATH, Vf::Text(path)),
                (h::S_DEADLINE_MS, Vf::U(ms)),
                (h::S_FINAL, Vf::U(1)),
            ];
            if resend {
                sigs.push((h::S_RESEND, Vf::U(1)));
            }
            rewritten |=
                Self::run_content_gate(bound, &sigs, wire_format, body, None, "send").await?;
        }
        if let Some(tx) = &self.tap_tx {
            let sigs = [
                (h::S_STAGE, Vf::U(h::STAGE_SEND)),
                (h::S_GRANT, Vf::U(h::GRANT_RO)),
                (h::S_WIRE_FORMAT, Vf::Text(wire_format)),
                (h::S_METHOD, Vf::Text(method)),
                (h::S_PATH, Vf::Text(path)),
                (h::S_FINAL, Vf::U(1)),
            ];
            emit_taps(tx, &self.send_taps, attached, &sigs, body, wire_format);
        }
        Ok(rewritten)
    }

    /// Point 3 (`STAGE_OUTPUT`): screens response chunk/window with optional `PRIOR_TAIL`.
    ///
    /// # Errors
    /// Returns [`HookReject`] if an output gate vetoes the response, attempts an unauthorized rewrite, or fails closed.
    pub async fn gate_output(
        &self,
        attached: &[&str],
        wire_format: &str,
        prior_tail: &[u8],
        body: &mut Vec<u8>,
        final_window: bool,
    ) -> Result<(), HookReject> {
        for bound in self.output_gates.iter().filter(|b| is_active(b, attached)) {
            let mut sigs = vec![
                (h::S_STAGE, Vf::U(h::STAGE_OUTPUT)),
                (h::S_GRANT, Vf::U(grant_u64(bound.grant))),
                (h::S_WIRE_FORMAT, Vf::Text(wire_format)),
                (
                    h::S_RELEASE_LEN,
                    Vf::U(u64::try_from(body.len()).unwrap_or(0)),
                ),
            ];
            if final_window {
                sigs.push((h::S_FINAL, Vf::U(1)));
            }
            Self::run_content_gate(bound, &sigs, wire_format, body, Some(prior_tail), "output")
                .await?;
        }
        if let Some(tx) = &self.tap_tx {
            let mut sigs = vec![
                (h::S_STAGE, Vf::U(h::STAGE_OUTPUT)),
                (h::S_GRANT, Vf::U(h::GRANT_RO)),
                (h::S_WIRE_FORMAT, Vf::Text(wire_format)),
            ];
            if final_window {
                sigs.push((h::S_FINAL, Vf::U(1)));
            }
            emit_taps(tx, &self.output_taps, attached, &sigs, body, wire_format);
        }
        Ok(())
    }

    /// Point 4 (`POINT_NOTIFY`): fire-and-forget post-exchange summary tap.
    pub fn notify_exchange(
        &self,
        attached: &[&str],
        status: u16,
        member: Option<&str>,
        outcome: &str,
    ) {
        let Some(tx) = &self.tap_tx else {
            return;
        };
        for bound in self.notify_taps.iter().filter(|b| is_active(b, attached)) {
            let mut sigs = vec![
                (h::S_STAGE, Vf::U(h::STAGE_RESPONSE)),
                (h::S_STATUS, Vf::U(u64::from(status))),
                (h::S_OUTCOME, Vf::Text(outcome)),
            ];
            if let Some(m) = member {
                sigs.push((h::S_STAGE_MEMBER, Vf::Text(m)));
            }
            send_tap(tx, bound, &hook_view(&sigs, &[], None, None));
        }
    }
}

fn emit_taps(
    tx: &tokio::sync::mpsc::Sender<TapJob>,
    taps: &[BoundHook],
    attached: &[&str],
    sigs: &[(u32, hcodec::ViewFact<'_>)],
    body: &[u8],
    wire_format: &str,
) {
    for bound in taps.iter().filter(|b| is_active(b, attached)) {
        let conv = (bound.grant != HookGrant::None).then_some(body);
        send_tap(tx, bound, &hook_view(sigs, &[], conv, Some(wire_format)));
    }
}

fn send_tap(tx: &tokio::sync::mpsc::Sender<TapJob>, bound: &BoundHook, hv: &hcodec::HookView<'_>) {
    if let Some(view) = encode_view_bytes(hv, None) {
        let _ = tx.try_send(TapJob {
            hook: Arc::clone(&bound.hook),
            point: h::POINT_NOTIFY,
            view,
            timeout: bound.timeout,
        });
    }
}

const fn hook_view<'a>(
    signals: &'a [(u32, hcodec::ViewFact<'a>)],
    candidates: &'a [hcodec::CandidateIn<'a>],
    conversation: Option<&'a [u8]>,
    content_type: Option<&'a str>,
) -> hcodec::HookView<'a> {
    hcodec::HookView {
        signals,
        fields: &[],
        candidates,
        budgets: &[],
        conversation,
        content_type,
        body: None,
        identity: None,
    }
}

struct ChildCapture {
    status: u16,
    body: Vec<u8>,
    limit: usize,
    over: bool,
}

impl Respond for ChildCapture {
    fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let mut idx = 0;
        if pieces & t::E_HEAD != 0 {
            if let Some(head) = parts.get(idx) {
                for rec in Records::new(head).flatten() {
                    if rec.tag == g::H_STATUS {
                        if let Ok(code) = rec.pod::<U32Rec>() {
                            self.status = u16::try_from(code.value).unwrap_or(500);
                        }
                    }
                }
            }
            idx += 1;
        }
        if pieces & t::E_BODY != 0 {
            if let Some(body) = parts.get(idx) {
                if self.over || self.body.len().saturating_add(body.len()) > self.limit {
                    self.over = true;
                } else {
                    self.body.extend_from_slice(body);
                }
            }
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn cut(&mut self) {}
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type ChildOutcome = Result<(u16, Vec<u8>), NeedErr>;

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
    once: Mutex<Option<ChildOutcome>>,
}

impl HookChildRunner {
    fn new(hook_name: &str, grant: Arc<HookChildDispatch>, ctx: ChildContext<'_>) -> Self {
        Self {
            hook_name: hook_name.to_owned(),
            grant,
            servings: ctx.node.servings(),
            ledger: ctx.node.ledger_arc(),
            upstream_timeout: ctx.node.upstream_timeout_duration(),
            child_id: ctx.node.next_request_id(),
            key: ctx.key.map(str::to_owned),
            group: ctx.group.map(str::to_owned),
            subject: ctx.subject.map(str::to_owned),
            once: Mutex::new(None),
        }
    }

    fn cache(&self, outcome: ChildOutcome) -> ChildOutcome {
        let mut slot = self.once.lock().unwrap_or_else(PoisonError::into_inner);
        slot.get_or_insert(outcome).clone()
    }
}

impl ChildDispatch for HookChildRunner {
    fn dispatch<'a>(&'a self, cx: &'a Caller<'_>, payload: &'a [u8]) -> Answer<'a, (u16, Vec<u8>)> {
        let (caller_name, body) = (cx.name.to_owned(), payload.to_vec());
        Box::pin(async move {
            if caller_name != self.hook_name {
                return Err(NeedErr::Denied);
            }
            if let Some(kept) = self
                .once
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            {
                return kept;
            }
            if body.len() > self.grant.max_input_bytes {
                return self.cache(Err(NeedErr::Limit));
            }
            let grant = Arc::clone(&self.grant);
            let servings = Arc::clone(&self.servings);
            let Some(idx) = self.key.as_ref().and_then(|_| {
                servings.iter().position(|s| {
                    s.snapshot.term == grant.plane
                        && s.snapshot
                            .matched(&grant.operation, &grant.target)
                            .is_some()
                        && s.snapshot.walk(&grant.target_binding).is_some()
                })
            }) else {
                return self.cache(Err(NeedErr::Denied));
            };
            let mut head = Reply::new();
            if head
                .put_text(g::H_METHOD, &grant.operation)
                .and_then(|()| head.put_text(g::H_PATH, &grant.target))
                .and_then(|()| head.put_pair(g::PAIR, "content-type", b"application/json"))
                .is_err()
            {
                return self.cache(Err(NeedErr::Unavailable));
            }
            let req = Request {
                head: head.as_bytes().to_vec(),
                body,
                ..Request::default()
            };
            let (ledger, key, group, subject) = (
                Arc::clone(&self.ledger),
                self.key.clone(),
                self.group.clone(),
                self.subject.clone(),
            );
            let (child_id, head_timeout) = (self.child_id, self.upstream_timeout);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let _guard = AbortOnDrop(tokio::task::spawn_local(async move {
                let serving = &servings[idx];
                let Some((_, route)) = serving.snapshot.matched(&grant.operation, &grant.target)
                else {
                    let _ = tx.send(Err(NeedErr::Denied));
                    return;
                };
                let field = format!("allowed_{}", grant.plane);
                let grants = crate::grants::Grants::stated([(
                    field.as_str(),
                    vec![grant.target_binding.clone()],
                )]);
                let meter = crate::exchange::Meter {
                    ledger: &ledger,
                    key: key.as_deref(),
                    group: group.as_deref(),
                    keys: None,
                    held: None,
                    operator: false,
                    route_headers: false,
                    minted_via: None,
                    ticket_record: &[],
                    node: None,
                    principal: None,
                    line: None,
                    head_timeout,
                };
                let mut cap = ChildCapture {
                    status: 0,
                    body: Vec::new(),
                    limit: grant.max_output_bytes,
                    over: false,
                };
                let run = Box::pin(crate::exchange::run(
                    serving,
                    route,
                    &req,
                    child_id,
                    (&grants, subject.as_deref(), &[][..]),
                    meter,
                    &mut cap,
                ));
                let outcome = match tokio::time::timeout(
                    Duration::from_millis(grant.timeout_ms),
                    run,
                )
                .await
                {
                    Err(_) => Err(NeedErr::Timeout),
                    Ok(()) if cap.over => Err(NeedErr::Limit),
                    Ok(()) if matches!(cap.status, 402 | 403 | 429) => Err(NeedErr::Denied),
                    Ok(()) if cap.status == 0 => Err(NeedErr::Unavailable),
                    Ok(()) => Ok((cap.status, cap.body)),
                };
                let _ = tx.send(outcome);
            }));
            self.cache(rx.await.unwrap_or(Err(NeedErr::Unavailable)))
        })
    }
}

#[cfg(test)]
mod route_order_tests {
    use super::apply_order;

    #[test]
    fn later_route_gate_maps_order_through_original_candidate_indices() {
        let orig = vec![10, 20, 30];
        let mut eligible = orig.clone();
        // Gate 1 reverses order: [30, 20, 10]
        apply_order(&mut eligible, &orig, &[2, 1, 0]);
        assert_eq!(eligible, vec![30, 20, 10]);
        // Gate 2 sees original candidate list [10, 20, 30] and prefers index 1 (20) then index 0 (10)
        apply_order(&mut eligible, &orig, &[1, 0]);
        assert_eq!(eligible, vec![20, 10, 30]);
        // Restrict removes 10, leaving [20, 30]; gate 3 asking for [0, 2] must not restore 10
        eligible.retain(|&m| m != 10);
        apply_order(&mut eligible, &orig, &[0, 2]);
        assert_eq!(eligible, vec![30, 20]);
    }
}
