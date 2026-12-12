// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook runtime (Stage-2 Subsystem 2b): executes `KindCode::Hook` plugins at
//! `POINT_ROUTE` (ranking/complexity/gates), `STAGE_SEND` (pre-send gates & taps),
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
use busbar_plugin_sdk::host_side::codec::hook as hcodec;
use busbar_plugin_sdk::records::Reply;

const BOOT_FATAL: u16 = 9007;
const TAP_QUEUE_CAP: usize = 4096;

/// Refusal decided by a hook gate (`VERB_REJECT` or fail-closed error).
#[derive(Clone, Debug)]
pub struct HookReject {
    pub status: u16,
    pub message: String,
}

#[derive(Clone, Debug)]
struct BoundHook {
    hook: Arc<Hook>,
    on_error: HookOnError,
    timeout: Duration,
    grant: HookGrant,
    output_overlap_bytes: usize,
}

struct TapJob {
    hook: Arc<Hook>,
    point: u32,
    view: Vec<u8>,
    timeout: Duration,
}

/// Process-level hook runtime attached to each `Serving`.
#[derive(Debug)]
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
    std::thread::Builder::new()
        .name("busbar-hook-taps".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                while let Some(job) = rx.recv().await {
                    let _ = job.hook.call(job.point, &job.view, job.timeout).await;
                }
            });
        })
        .ok();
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
            let meta = match Hook::describe_meta(img) {
                Ok(m) => m,
                Err(r) => {
                    refusals.push(format!("hooks.{}: {}", def.name, r.text));
                    continue;
                }
            };
            if def.stages.contains(&HookStage::Send) || def.stages.contains(&HookStage::Output) {
                if let Err(err) = hcodec::bind_send_output(meta.points, meta.revision, def.tap) {
                    refusals.push(format!(
                        "hooks.{}: cannot bind at send/output stage: {err:?}",
                        def.name
                    ));
                }
            }
            if let Err(r) = Hook::check(
                img,
                &def.name,
                def.settings_json.as_bytes(),
                Accept(def.accept),
            ) {
                refusals.push(format!("hooks.{}: {}", def.name, r.text));
            }
        }
        refusals
    }

    /// Opens linked `D_WORD` routing hooks (`hooks-ranking`) plus every operator-configured `hooks.<name>`.
    pub fn open(images: &[Image], settled: &Settled, opening: &Opening) -> Result<Self, Refusal> {
        let mut word_hooks: HashMap<Box<str>, Arc<Hook>> = HashMap::new();
        let mut route_gates = Vec::new();
        let mut send_gates = Vec::new();
        let mut send_taps = Vec::new();
        let mut output_gates = Vec::new();
        let mut output_taps = Vec::new();
        let mut notify_taps = Vec::new();

        for img in images
            .iter()
            .filter(|i| i.kind == KindCode::Hook && i.linked)
        {
            let Ok(meta) = Hook::describe_meta(img) else {
                continue;
            };
            if meta.words.is_empty() {
                continue;
            }
            let opened = Arc::new(Hook::open(
                img,
                img.alias.as_ref(),
                b"{}",
                opening,
                Accept::default(),
            )?);
            for w in &meta.words {
                word_hooks.insert(w.clone(), Arc::clone(&opened));
            }
        }

        for def in settled.hooks() {
            let bound = Self::open_def(images, &def, opening)?;
            for w in &bound.hook.meta().words {
                word_hooks.insert(w.clone(), Arc::clone(&bound.hook));
            }
            let stages = if def.stages.is_empty() {
                if def.tap {
                    vec![HookStage::Notify]
                } else {
                    vec![HookStage::Route]
                }
            } else {
                def.stages.clone()
            };
            for stage in stages {
                match (stage, def.tap) {
                    (HookStage::Route, false) => route_gates.push(bound.clone()),
                    (HookStage::Send, false) => send_gates.push(bound.clone()),
                    (HookStage::Send, true) => send_taps.push(bound.clone()),
                    (HookStage::Output, false) => output_gates.push(bound.clone()),
                    (HookStage::Output, true) => output_taps.push(bound.clone()),
                    (HookStage::Notify, _) | (HookStage::Route, true) => {
                        notify_taps.push(bound.clone());
                    }
                }
            }
        }

        let has_taps = !send_taps.is_empty() || !output_taps.is_empty() || !notify_taps.is_empty();
        let tap_tx = has_taps.then(spawn_tap_worker);
        Ok(Self {
            word_hooks,
            route_gates,
            send_gates,
            send_taps,
            output_gates,
            output_taps,
            notify_taps,
            tap_tx,
        })
    }

    fn open_def(images: &[Image], def: &HookDef, opening: &Opening) -> Result<BoundHook, Refusal> {
        let Some(img) = find_hook_image(images, &def.module) else {
            return Err(Refusal::new(
                BOOT_FATAL,
                format!(
                    "hooks.{}: hook module '{}' is not admitted",
                    def.name, def.module
                ),
            ));
        };
        let hook = Arc::new(Hook::open(
            img,
            &def.name,
            def.settings_json.as_bytes(),
            opening,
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
            hook,
            on_error: def.on_error,
            timeout: Duration::from_millis(def.timeout_ms),
            grant: def.grant,
            output_overlap_bytes: def.output_overlap_bytes,
        })
    }

    pub fn has_route_work(&self, strategy: Option<&str>) -> bool {
        !self.route_gates.is_empty() || strategy.is_some_and(|w| self.word_hooks.contains_key(w))
    }

    pub fn has_send_work(&self) -> bool {
        !self.send_gates.is_empty() || !self.send_taps.is_empty()
    }

    pub fn has_output_work(&self) -> bool {
        !self.output_gates.is_empty() || !self.output_taps.is_empty()
    }

    pub fn has_notify_work(&self) -> bool {
        !self.notify_taps.is_empty()
    }

    pub fn max_output_overlap(&self) -> usize {
        self.output_gates
            .iter()
            .map(|h| h.output_overlap_bytes)
            .max()
            .unwrap_or(0)
    }

    /// Point 1 (`POINT_ROUTE`): invokes matching `D_WORD` strategy hook and any attached route gates.
    pub async fn rank_route(
        &self,
        strategy: Option<&str>,
        members: &[crate::snapshot::Member],
        candidates: &[hcodec::CandidateIn<'_>],
        signals: &[(u32, hcodec::ViewFact<'_>)],
        eligible: &mut Vec<usize>,
    ) -> Result<(), HookReject> {
        let hv = hcodec::HookView {
            signals,
            fields: &[],
            candidates,
            budgets: &[],
            conversation: None,
            content_type: None,
            body: None,
            identity: None,
        };
        let Some(base_view) = encode_view_bytes(&hv, None) else {
            return Ok(());
        };
        if let Some(word) = strategy {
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
                        Self::apply_route_outcome(&outcome, members, eligible)?;
                    }
                }
            }
        }
        for bound in &self.route_gates {
            match bound
                .hook
                .call(h::POINT_ROUTE, &base_view, bound.timeout)
                .await
            {
                Ok(outcome) => Self::apply_route_outcome(&outcome, members, eligible)?,
                Err(why) => {
                    if bound.on_error == HookOnError::FailClosed {
                        return Err(HookReject {
                            status: 503,
                            message: why,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn apply_route_outcome(
        outcome: &busbar_host::kinds::HookOutcome,
        members: &[crate::snapshot::Member],
        eligible: &mut Vec<usize>,
    ) -> Result<(), HookReject> {
        match outcome.verb {
            h::VERB_PREFER | h::VERB_PRIORITIZE => apply_order(eligible, &outcome.order),
            h::VERB_RESTRICT => {
                eligible.retain(|&at| {
                    members
                        .get(at)
                        .is_some_and(|m| outcome.restrict.iter().any(|r| r.as_ref() == m.name))
                });
            }
            h::VERB_REJECT => {
                return Err(HookReject {
                    status: outcome.reject_status.unwrap_or(403),
                    message: outcome
                        .message
                        .clone()
                        .unwrap_or_else(|| "request rejected by hook".to_owned()),
                });
            }
            _ => {}
        }
        Ok(())
    }

    /// Point 2 (`STAGE_SEND`): inline send gates (fail-closed by default, `GRANT_RO` rewrite refusal)
    /// and fire-and-forget send taps. Returns `true` if `body` was rewritten.
    pub async fn gate_send(
        &self,
        method: &str,
        path: &str,
        wire_format: &str,
        body: &mut Vec<u8>,
        resend: bool,
    ) -> Result<bool, HookReject> {
        let mut rewritten = false;
        for bound in &self.send_gates {
            let mut sigs = vec![
                (h::S_STAGE, hcodec::ViewFact::U(h::STAGE_SEND)),
                (h::S_GRANT, hcodec::ViewFact::U(grant_u64(bound.grant))),
                (h::S_WIRE_FORMAT, hcodec::ViewFact::Text(wire_format)),
                (h::S_METHOD, hcodec::ViewFact::Text(method)),
                (h::S_PATH, hcodec::ViewFact::Text(path)),
                (
                    h::S_DEADLINE_MS,
                    hcodec::ViewFact::U(u64::try_from(bound.timeout.as_millis()).unwrap_or(5000)),
                ),
                (h::S_FINAL, hcodec::ViewFact::U(1)),
            ];
            if resend {
                sigs.push((h::S_RESEND, hcodec::ViewFact::U(1)));
            }
            let hv = hcodec::HookView {
                signals: &sigs,
                fields: &[],
                candidates: &[],
                budgets: &[],
                conversation: (bound.grant != HookGrant::None).then_some(body.as_slice()),
                content_type: Some(wire_format),
                body: None,
                identity: None,
            };
            let Some(view_bytes) = encode_view_bytes(&hv, None) else {
                if bound.on_error == HookOnError::FailClosed {
                    return Err(HookReject {
                        status: 503,
                        message: "send gate view exceeded buffer limit".to_owned(),
                    });
                }
                continue;
            };
            match bound
                .hook
                .call(h::POINT_ROUTE, &view_bytes, bound.timeout)
                .await
            {
                Ok(outcome) => match outcome.verb {
                    h::VERB_REJECT => {
                        return Err(HookReject {
                            status: outcome.reject_status.unwrap_or(403),
                            message: outcome
                                .message
                                .unwrap_or_else(|| "request rejected by send hook".to_owned()),
                        });
                    }
                    h::VERB_REWRITE => {
                        if bound.grant != HookGrant::Rw {
                            return Err(HookReject {
                                status: 500,
                                message: "send hook attempted rewrite under read-only grant"
                                    .to_owned(),
                            });
                        }
                        if let Some(next) = outcome.rewrite {
                            *body = next;
                            rewritten = true;
                        }
                    }
                    _ => {}
                },
                Err(why) => {
                    if bound.on_error == HookOnError::FailClosed {
                        return Err(HookReject {
                            status: 503,
                            message: why,
                        });
                    }
                }
            }
        }
        if let Some(tx) = &self.tap_tx {
            for bound in &self.send_taps {
                let sigs = [
                    (h::S_STAGE, hcodec::ViewFact::U(h::STAGE_SEND)),
                    (h::S_GRANT, hcodec::ViewFact::U(h::GRANT_RO)),
                    (h::S_WIRE_FORMAT, hcodec::ViewFact::Text(wire_format)),
                    (h::S_METHOD, hcodec::ViewFact::Text(method)),
                    (h::S_PATH, hcodec::ViewFact::Text(path)),
                    (h::S_FINAL, hcodec::ViewFact::U(1)),
                ];
                let hv = hcodec::HookView {
                    signals: &sigs,
                    fields: &[],
                    candidates: &[],
                    budgets: &[],
                    conversation: (bound.grant != HookGrant::None).then_some(body.as_slice()),
                    content_type: Some(wire_format),
                    body: None,
                    identity: None,
                };
                if let Some(view) = encode_view_bytes(&hv, None) {
                    let _ = tx.try_send(TapJob {
                        hook: Arc::clone(&bound.hook),
                        point: h::POINT_NOTIFY,
                        view,
                        timeout: bound.timeout,
                    });
                }
            }
        }
        Ok(rewritten)
    }

    /// Point 3 (`STAGE_OUTPUT`): screens response chunk/window with optional `PRIOR_TAIL`.
    pub async fn gate_output(
        &self,
        wire_format: &str,
        prior_tail: &[u8],
        body: &mut Vec<u8>,
        final_window: bool,
    ) -> Result<(), HookReject> {
        for bound in &self.output_gates {
            let mut sigs = vec![
                (h::S_STAGE, hcodec::ViewFact::U(h::STAGE_OUTPUT)),
                (h::S_GRANT, hcodec::ViewFact::U(grant_u64(bound.grant))),
                (h::S_WIRE_FORMAT, hcodec::ViewFact::Text(wire_format)),
                (
                    h::S_RELEASE_LEN,
                    hcodec::ViewFact::U(u64::try_from(body.len()).unwrap_or(0)),
                ),
            ];
            if final_window {
                sigs.push((h::S_FINAL, hcodec::ViewFact::U(1)));
            }
            let hv = hcodec::HookView {
                signals: &sigs,
                fields: &[],
                candidates: &[],
                budgets: &[],
                conversation: (bound.grant != HookGrant::None).then_some(body.as_slice()),
                content_type: Some(wire_format),
                body: None,
                identity: None,
            };
            let tail = (bound.grant != HookGrant::None).then_some(prior_tail);
            let Some(view_bytes) = encode_view_bytes(&hv, tail) else {
                if bound.on_error == HookOnError::FailClosed {
                    return Err(HookReject {
                        status: 503,
                        message: "output gate view exceeded buffer limit".to_owned(),
                    });
                }
                continue;
            };
            match bound
                .hook
                .call(h::POINT_ROUTE, &view_bytes, bound.timeout)
                .await
            {
                Ok(outcome) => match outcome.verb {
                    h::VERB_REJECT => {
                        return Err(HookReject {
                            status: outcome.reject_status.unwrap_or(403),
                            message: outcome
                                .message
                                .unwrap_or_else(|| "response rejected by output hook".to_owned()),
                        });
                    }
                    h::VERB_REWRITE => {
                        if bound.grant != HookGrant::Rw {
                            return Err(HookReject {
                                status: 500,
                                message: "output hook attempted rewrite under read-only grant"
                                    .to_owned(),
                            });
                        }
                        if let Some(next) = outcome.rewrite {
                            *body = next;
                        }
                    }
                    _ => {}
                },
                Err(why) => {
                    if bound.on_error == HookOnError::FailClosed {
                        return Err(HookReject {
                            status: 503,
                            message: why,
                        });
                    }
                }
            }
        }
        if let Some(tx) = &self.tap_tx {
            for bound in &self.output_taps {
                let mut sigs = vec![
                    (h::S_STAGE, hcodec::ViewFact::U(h::STAGE_OUTPUT)),
                    (h::S_GRANT, hcodec::ViewFact::U(h::GRANT_RO)),
                    (h::S_WIRE_FORMAT, hcodec::ViewFact::Text(wire_format)),
                ];
                if final_window {
                    sigs.push((h::S_FINAL, hcodec::ViewFact::U(1)));
                }
                let hv = hcodec::HookView {
                    signals: &sigs,
                    fields: &[],
                    candidates: &[],
                    budgets: &[],
                    conversation: (bound.grant != HookGrant::None).then_some(body.as_slice()),
                    content_type: Some(wire_format),
                    body: None,
                    identity: None,
                };
                if let Some(view) = encode_view_bytes(&hv, None) {
                    let _ = tx.try_send(TapJob {
                        hook: Arc::clone(&bound.hook),
                        point: h::POINT_NOTIFY,
                        view,
                        timeout: bound.timeout,
                    });
                }
            }
        }
        Ok(())
    }

    /// Point 4 (`POINT_NOTIFY`): fire-and-forget post-exchange summary tap.
    pub fn notify_exchange(&self, status: u16, member: Option<&str>, outcome: &str) {
        let Some(tx) = &self.tap_tx else {
            return;
        };
        for bound in &self.notify_taps {
            let mut sigs = vec![
                (h::S_STAGE, hcodec::ViewFact::U(h::STAGE_RESPONSE)),
                (h::S_STATUS, hcodec::ViewFact::U(u64::from(status))),
                (h::S_OUTCOME, hcodec::ViewFact::Text(outcome)),
            ];
            if let Some(m) = member {
                sigs.push((h::S_STAGE_MEMBER, hcodec::ViewFact::Text(m)));
            }
            let hv = hcodec::HookView {
                signals: &sigs,
                fields: &[],
                candidates: &[],
                budgets: &[],
                conversation: None,
                content_type: None,
                body: None,
                identity: None,
            };
            if let Some(view) = encode_view_bytes(&hv, None) {
                let _ = tx.try_send(TapJob {
                    hook: Arc::clone(&bound.hook),
                    point: h::POINT_NOTIFY,
                    view,
                    timeout: bound.timeout,
                });
            }
        }
    }
}
