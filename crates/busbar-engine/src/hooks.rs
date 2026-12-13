// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook runtime (Stage-2 Subsystem 2b): executes `KindCode::Hook` plugins at
//! `POINT_ROUTE` (ordering/scoring/gates), `STAGE_SEND` (pre-send gates & taps),
//! `STAGE_OUTPUT` (response gates & taps), and `POINT_NOTIFY` (post-exchange taps).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use busbar_config::{HookDef, HookGrant, HookOnError, HookStage, Settled};
use busbar_errors::Refusal;
use busbar_host::egress::Accept;
use busbar_host::kinds::Hook;
use busbar_host::needs::Opening;
use busbar_host::Image;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::hook as h;
use busbar_plugin_sdk::host_side::codec::hook::{self as hcodec, ViewFact as Vf};
use busbar_plugin_sdk::records::Reply;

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
    HookReject {
        status,
        message: message.into(),
        hook: hook.map(str::to_owned),
    }
}

const POLICY_REFUSED_MSG: &str = "the request was refused by policy";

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

fn apply_order(eligible: &mut Vec<usize>, order: &[u32]) {
    if order.is_empty() {
        return;
    }
    let mut reordered = Vec::with_capacity(eligible.len());
    let mut seen = vec![false; eligible.len()];
    for &idx in order {
        let Ok(pos) = usize::try_from(idx) else {
            continue;
        };
        if let (Some(&member_at), Some(flag)) = (eligible.get(pos), seen.get_mut(pos)) {
            if !*flag {
                *flag = true;
                reordered.push(member_at);
            }
        }
    }
    for (pos, &member_at) in eligible.iter().enumerate() {
        if !seen.get(pos).copied().unwrap_or(false) {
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
        let (bound_json, secrets) = match custody {
            Some(c) => c
                .bind_config(img, &def.settings_json)
                .map_err(|r| Refusal::new(BOOT_FATAL, format!("hooks.{}: {}", def.name, r.text)))?,
            None => (def.settings_json.clone(), Vec::new()),
        };
        let held = opening.clone().holding_all(secrets);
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
        candidates: &[hcodec::CandidateIn<'_>],
        signals: &[(u32, hcodec::ViewFact<'_>)],
        content: Option<(&[u8], Option<&str>)>,
        eligible: &mut Vec<usize>,
    ) -> Result<(), HookReject> {
        let hv = hook_view(signals, candidates, None, None);
        let Some(base_view) = encode_view_bytes(&hv, None) else {
            return if let Some(b) = self
                .route_gates
                .iter()
                .find(|b| is_active(b, attached) && b.on_error == HookOnError::FailClosed)
            {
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
            attached
                .iter()
                .copied()
                .find(|&w| self.word_hooks.contains_key(w))
        });
        if let Some(word) = word {
            if let Some(hook) = self.word_hooks.get(word) {
                let mut sigs = signals.to_vec();
                sigs.push((h::S_ROUTING_POLICY, hcodec::ViewFact::Text(word)));
                let whv = hcodec::HookView {
                    signals: &sigs,
                    ..hv
                };
                if let Some(wview) = encode_view_bytes(&whv, None) {
                    if let Ok(outcome) = hook
                        .call(h::POINT_ROUTE, &wview, Duration::from_secs(2))
                        .await
                    {
                        Self::apply_route_outcome(Some(word), false, &outcome, members, eligible)?;
                    }
                }
            }
        }
        for bound in self.route_gates.iter().filter(|b| is_active(b, attached)) {
            let granted = match (bound.grant != HookGrant::None)
                .then_some(content)
                .flatten()
                .filter(|(b, _)| !b.is_empty())
            {
                Some((b, ct)) => {
                    match encode_view_bytes(&hook_view(signals, candidates, Some(b), ct), None) {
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
                }
                None => None,
            };
            let view = granted.as_deref().unwrap_or(&base_view);
            match bound.hook.call(h::POINT_ROUTE, view, bound.timeout).await {
                Ok(out) => Self::apply_route_outcome(
                    Some(&bound.name),
                    bound.expose_message,
                    &out,
                    members,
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
        eligible: &mut Vec<usize>,
    ) -> Result<(), HookReject> {
        match outcome.verb {
            h::VERB_PREFER | h::VERB_PRIORITIZE => apply_order(eligible, &outcome.order),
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
        let hv = hook_view(
            sigs,
            &[],
            granted.then_some(body.as_slice()),
            Some(wire_format),
        );
        let Some(view) = encode_view_bytes(&hv, granted.then_some(prior_tail).flatten()) else {
            return if bound.on_error == HookOnError::FailClosed {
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
                if bound.grant != HookGrant::Rw {
                    return Err(reject(
                        Some(&bound.name),
                        500,
                        format!("{stage} hook rewrite under RO grant"),
                    ));
                }
                Ok(out.rewrite.map(|next| *body = next).is_some())
            }
            Ok(_) => Ok(false),
            Err(why) if bound.on_error == HookOnError::FailClosed => {
                Err(reject(Some(&bound.name), 503, why))
            }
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
