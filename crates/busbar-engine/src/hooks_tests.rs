// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side-file tests for `HookRuntime` Theme A behaviour:
//! - `VERB_REWRITE` permitted at `STAGE_OUTPUT` under `HookGrant::Rw` and refused under `HookGrant::Ro`
//! - Engine-supplied `P_FIELD` metadata hints (`plane`, `provider`, `direction`, `origin`, `destination`)
//!   and `S_MESSAGE_KIND` (`MESSAGE_TEXT` / `MESSAGE_BINARY`) forwarded on `gate_send` and `gate_output`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use busbar_host::kinds::Transport;
use busbar_host::needs::Opening;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::hook::{self, Verdict as HookVerdict};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{
    metric, tag as g, FactRec, FactTextRec, Out, Records, Writer as _,
};
use busbar_plugin_sdk::types::Bytes;
use busbar_plugin_sdk::Hook;

use crate::hooks::{HookMeta, HookRuntime};

struct DummyTransport;

impl Open for DummyTransport {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

impl busbar_plugin_sdk::Transport for DummyTransport {
    type Session = DummyTransport;
    fn begin(
        &self,
        _h: &Host,
        _conn: &busbar_plugin_sdk::transport::ConnInfo<'_>,
        _out: &mut Out<'_>,
    ) -> Result<Self::Session, Fail> {
        Ok(DummyTransport)
    }
}

mod dummy_transport_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Transport, DummyTransport, name: "hooks-test-dummy-transport");
}

#[derive(Clone, Debug, Default)]
struct Captured {
    stage: Option<u64>,
    grant: Option<u64>,
    message_kind: Option<u64>,
    wire_format: Option<String>,
    content_type: Option<String>,
    fields: BTreeMap<String, String>,
    content: Vec<u8>,
}

static LAST_CAPTURE: Mutex<Option<Captured>> = Mutex::new(None);
/// Held by each test that drives [`RewritingHook`]: the capture is the process's.
static CAPTURING: Mutex<()> = Mutex::new(());

struct RewritingHook;

impl Open for RewritingHook {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        let mut points = [0u8; 8];
        let mask = (1u32 << hook::POINT_ROUTE) | (1u32 << hook::POINT_NOTIFY);
        points[..4].copy_from_slice(&mask.to_le_bytes());
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON);
        d.item(hook::tag::D_POINTS, &points);
    }
}

impl Hook for RewritingHook {
    fn on(&self, _h: &Host, _point: u32, view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let mut cap = Captured::default();
        for rec in Records::new(view.get()).flatten() {
            match rec.tag {
                g::FACT => {
                    if let Ok(fact) = rec.pod::<FactRec>() {
                        match fact.key {
                            hook::S_STAGE => cap.stage = Some(fact.value),
                            hook::S_GRANT => cap.grant = Some(fact.value),
                            hook::S_MESSAGE_KIND => cap.message_kind = Some(fact.value),
                            _ => {}
                        }
                    }
                }
                g::FACT_TEXT => {
                    if let Ok((fact, text)) = rec.pod_tail::<FactTextRec>() {
                        if let Ok(v) = std::str::from_utf8(text) {
                            match fact.key {
                                hook::S_WIRE_FORMAT => cap.wire_format = Some(v.to_owned()),
                                hook::S_CONTENT_TYPE => cap.content_type = Some(v.to_owned()),
                                _ => {}
                            }
                        }
                    }
                }
                hook::tag::P_FIELD => {
                    if let Ok((k, v)) = rec.pair() {
                        if let Ok(s) = std::str::from_utf8(v) {
                            cap.fields.insert(k.to_owned(), s.to_owned());
                        }
                    }
                }
                hook::tag::CONTENT => cap.content = rec.body.to_vec(),
                _ => {}
            }
        }
        let body = cap.content.clone();
        *crate::lock_of(&LAST_CAPTURE) = Some(cap);

        if body == b"{\"card\":\"4111\"}" {
            out.put_pod(
                hook::tag::VERDICT,
                &HookVerdict {
                    verb: hook::VERB_REWRITE,
                    reject_status: 0,
                },
            )
            .map_err(Fail::from)?;
            out.put(hook::tag::REWRITE, b"{\"card\":\"[MASKED]\"}")
                .map_err(Fail::from)?;
            return Ok(());
        }
        out.put_pod(
            hook::tag::VERDICT,
            &HookVerdict {
                verb: hook::VERB_ABSTAIN,
                reject_status: 0,
            },
        )
        .map_err(Fail::from)
    }
}

mod rewriting_hook_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, RewritingHook, name: "hooks-test-rewriting");
}

#[test]
fn output_gate_allows_rewrite_under_rw_refuses_under_ro_and_passes_metadata() {
    let _capturing = crate::lock_of(&CAPTURING);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio");
    let local = tokio::task::LocalSet::new();
    let t_img = busbar_host::admit(
        busbar_host::Linked {
            alias: "hooks-test-dummy-transport",
            plugin: &dummy_transport_fx::PLUGIN,
        },
        0,
    )
    .expect("admit transport");
    let h_img = busbar_host::admit(
        busbar_host::Linked {
            alias: "hooks-test-rewriting",
            plugin: &rewriting_hook_fx::PLUGIN,
        },
        1,
    )
    .expect("admit hook");
    let yaml = "\
config_version: 1
auth:
  chain: [anonymous]
hooks:
  rw_out:
    module: hooks-test-rewriting
    kind: gate
    stages: [send, output]
    prompt: rw
  ro_out:
    module: hooks-test-rewriting
    kind: gate
    stages: [output]
    prompt: ro
";
    let settled = busbar_config::load::read(yaml).expect("config");
    let transport = Arc::new(Transport::open(&t_img, "listen").expect("transport"));
    let opening = Opening::new(transport, Arc::new(settled.outbound.clone()), None);
    let hooks = HookRuntime::open(&[h_img], &settled, &opening, None).expect("hooks open");

    assert!(hooks.has_rw_output_gate(&["rw_out"]));
    assert!(!hooks.has_rw_output_gate(&["ro_out"]));

    rt.block_on(local.run_until(async {
        // 1. STAGE_OUTPUT with GRANT_RW permits VERB_REWRITE and returns Ok(true).
        let mut out_body = b"{\"card\":\"4111\"}".to_vec();
        let meta = HookMeta {
            plane: "decisions",
            provider: "opa",
            direction: "output",
            origin: "opa",
            destination: "client",
            message_kind: Some(hook::MESSAGE_TEXT),
        };
        let changed = hooks
            .gate_output(
                (&["rw_out"], None),
                ("decisions", "application/json", "/v1/decide"),
                &[],
                &mut out_body,
                true,
                meta,
            )
            .await
            .expect("rw output rewrite succeeds");
        assert!(changed);
        assert_eq!(out_body, b"{\"card\":\"[MASKED]\"}");

        let cap = crate::lock_of(&LAST_CAPTURE)
            .clone()
            .expect("captured view");
        assert_eq!(cap.stage, Some(hook::STAGE_OUTPUT));
        assert_eq!(cap.grant, Some(hook::GRANT_RW));
        assert_eq!(cap.message_kind, Some(hook::MESSAGE_TEXT));
        assert_eq!(cap.wire_format.as_deref(), Some("decisions"));
        assert_eq!(
            cap.fields.get("plane").map(String::as_str),
            Some("decisions")
        );
        assert_eq!(cap.fields.get("provider").map(String::as_str), Some("opa"));
        assert_eq!(
            cap.fields.get("direction").map(String::as_str),
            Some("output")
        );
        assert_eq!(cap.fields.get("origin").map(String::as_str), Some("opa"));
        assert_eq!(
            cap.fields.get("destination").map(String::as_str),
            Some("client")
        );

        // 2. STAGE_OUTPUT with GRANT_RO refuses VERB_REWRITE with 500.
        let mut ro_body = b"{\"card\":\"4111\"}".to_vec();
        let err = hooks
            .gate_output(
                (&["ro_out"], None),
                ("decisions", "application/json", "/v1/decide"),
                &[],
                &mut ro_body,
                true,
                meta,
            )
            .await
            .expect_err("ro output rewrite must be refused");
        assert_eq!(err.status, 500);

        // 3. STAGE_SEND with MESSAGE_BINARY sets S_MESSAGE_KIND = MESSAGE_BINARY and octet-stream MIME.
        let mut bin_body = vec![0x00, 0xFF, 0x42];
        let bin_meta = HookMeta {
            plane: "streams",
            provider: "openai",
            direction: "send",
            origin: "client",
            destination: "openai",
            message_kind: Some(hook::MESSAGE_BINARY),
        };
        let bin_changed = hooks
            .gate_send(
                (&["rw_out"], None),
                ("MSG", "/v1/realtime", "openai_realtime"),
                &mut bin_body,
                false,
                bin_meta,
            )
            .await
            .expect("binary send abstains");
        assert!(!bin_changed);
        let bin_cap = crate::lock_of(&LAST_CAPTURE)
            .clone()
            .expect("captured binary view");
        assert_eq!(bin_cap.stage, Some(hook::STAGE_SEND));
        assert_eq!(bin_cap.message_kind, Some(hook::MESSAGE_BINARY));
        assert_eq!(
            bin_cap.content_type.as_deref(),
            Some("application/octet-stream")
        );
        assert_eq!(
            bin_cap.fields.get("plane").map(String::as_str),
            Some("streams")
        );
        assert_eq!(
            bin_cap.fields.get("direction").map(String::as_str),
            Some("send")
        );
    }));
}

/// A content screen that reads the wire only, as a packaged one may: at `send` it rejects a card number, at the request
/// stage it has no opinion. It counts each call it screened (`screened_total{verdict}`).
struct WireScreen;

impl Open for WireScreen {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        let mut points = [0u8; 8];
        let mask = (1u32 << hook::POINT_ROUTE) | (1u32 << hook::POINT_NOTIFY);
        points[..4].copy_from_slice(&mask.to_le_bytes());
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON);
        d.item(hook::tag::D_POINTS, &points);
        d.metric(
            7,
            metric::MX_COUNTER,
            "screened_total",
            "Calls screened, by verdict",
            &["verdict"],
        );
    }
}

impl Hook for WireScreen {
    fn on(&self, _h: &Host, point: u32, view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let (mut stage, mut content) = (0, &[][..]);
        for rec in Records::new(view.get()).flatten() {
            match rec.tag {
                g::FACT => {
                    if let Ok(fact) = rec.pod::<FactRec>() {
                        if fact.key == hook::S_STAGE {
                            stage = fact.value;
                        }
                    }
                }
                hook::tag::CONTENT => content = rec.body,
                _ => {}
            }
        }
        let screened = stage == hook::STAGE_SEND;
        let found = screened && content.windows(4).any(|w| w == b"4111");
        let (verb, reject_status) = if found && point == hook::POINT_ROUTE {
            (hook::VERB_REJECT, 422)
        } else {
            (hook::VERB_ABSTAIN, 0)
        };
        out.put_pod(
            hook::tag::VERDICT,
            &HookVerdict {
                verb,
                reject_status,
            },
        )
        .map_err(Fail::from)?;
        if screened {
            let verdict = if found { "found" } else { "clean" };
            out.put_metric(7, metric::MX_ADD, 1.0, &[verdict])
                .map_err(Fail::from)?;
        }
        Ok(())
    }
}

mod wire_screen_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, WireScreen, name: "hooks-test-wire-screen");
}

/// A plugin that only observes: it answers `POINT_NOTIFY` and no decision point.
struct Observer;

impl Open for Observer {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        let mut points = [0u8; 8];
        points[..4].copy_from_slice(&(1u32 << hook::POINT_NOTIFY).to_le_bytes());
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON);
        d.item(hook::tag::D_POINTS, &points);
    }
}

impl Hook for Observer {
    fn on(&self, _h: &Host, _point: u32, _view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(
            hook::tag::VERDICT,
            &HookVerdict {
                verb: hook::VERB_ABSTAIN,
                reject_status: 0,
            },
        )
        .map_err(Fail::from)
    }
}

mod observer_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, Observer, name: "hooks-test-observer");
}

/// The hook runtime of the `hooks:` definitions `defs` over the fixture plugins, or why it is refused.
fn opened(defs: &str) -> Result<HookRuntime, String> {
    let admit = |alias, plugin, n| {
        busbar_host::admit(busbar_host::Linked { alias, plugin }, n).expect("admit fixture")
    };
    let transport = admit("hooks-test-dummy-transport", &dummy_transport_fx::PLUGIN, 0);
    let images = [
        admit("hooks-test-wire-screen", &wire_screen_fx::PLUGIN, 1),
        admit("hooks-test-observer", &observer_fx::PLUGIN, 2),
        admit("hooks-test-forwarder", &forwarder_fx::PLUGIN, 3),
    ];
    let yaml = format!("config_version: 1\nauth:\n  chain: [anonymous]\nhooks:\n{defs}");
    let settled = busbar_config::load::read(&yaml).expect("config");
    let transport = Arc::new(Transport::open(&transport, "listen").expect("transport"));
    let opening = Opening::new(transport, Arc::new(settled.outbound.clone()), None);
    HookRuntime::open(&images, &settled, &opening, None).map_err(|refusal| refusal.to_string())
}

/// What the gate `gate` answers when `body` is about to be sent on `plane`: the refusal's status, or `None` when it passes.
fn sent_through((hooks, gate): (&HookRuntime, &str), plane: &str, body: &[u8]) -> Option<u16> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio");
    let meta = HookMeta::send(plane, "p", "upstream", Some(hook::MESSAGE_TEXT));
    let mut body = body.to_vec();
    let line = ("POST", "/v1/x", plane);
    rt.block_on(hooks.gate_send((&[gate], None), line, &mut body, false, meta))
        .err()
        .map(|reject| reject.status)
}

#[test]
fn a_prompt_gate_that_states_no_phase_screens_what_is_sent_on_every_plane() {
    let hooks = opened("  guard: { module: hooks-test-wire-screen, kind: gate, prompt: ro }\n")
        .expect("hooks open");
    for plane in ["pools", "tools", "agents", "decisions", "streams"] {
        assert_eq!(
            sent_through((&hooks, "guard"), plane, br#"{"card":"4111"}"#),
            Some(422),
            "{plane}: a gate shown the prompt must screen it"
        );
        assert_eq!(
            sent_through((&hooks, "guard"), plane, br#"{"card":"none"}"#),
            None,
            "{plane}"
        );
    }
}

#[test]
fn a_prompt_tap_that_states_no_phase_is_shown_what_is_sent() {
    let hooks = opened("  audit: { module: hooks-test-wire-screen, kind: tap, prompt: ro }\n")
        .expect("hooks open");
    assert!(hooks.has_send_work(&["audit"]), "shown the sent content");
    assert!(hooks.has_notify_work(&["audit"]), "and the outcome");
}

#[test]
fn a_gate_its_plugin_would_never_screen_with_is_refused() {
    for def in [
        "module: hooks-test-observer, kind: gate, prompt: ro",
        "module: hooks-test-observer, kind: gate, prompt: ro, phase: [request]",
        "module: hooks-test-wire-screen, kind: gate, phase: [send]",
        "module: hooks-test-wire-screen, kind: gate, phase: [output]",
    ] {
        let refused = opened(&format!("  guard: {{ {def} }}\n")).expect_err(def);
        assert!(refused.contains("hooks.guard"), "{def}: {refused}");
    }
}

#[test]
fn a_hooks_metric_records_are_kept_under_its_name() {
    let hooks = opened(
        "  counted: { module: hooks-test-wire-screen, kind: gate, prompt: ro, phase: [send] }\n",
    )
    .expect("hooks open");
    for (body, passes) in [("none", true), ("none", true), ("4111", false)] {
        assert_eq!(
            sent_through((&hooks, "counted"), "pools", body.as_bytes()).is_none(),
            passes
        );
    }
    let families = crate::metrics::registry().default_families();
    let family = families
        .iter()
        .find(|f| f.name == "screened_total")
        .expect("the declared metric is served");
    let count = |verdict: &str| {
        let labels = [
            ("kind", "hook"),
            ("instance", "counted"),
            ("verdict", verdict),
        ];
        let of = |s: &&crate::metrics::Sample| {
            s.labels
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .eq(labels)
        };
        family.samples.iter().find(of).map(|s| s.value)
    };
    assert_eq!((count("clean"), count("found")), (Some(2.0), Some(1.0)));
}

/// A plugin that works on the request document: it decides and rewrites at the request stage.
struct Forwarder;

impl Open for Forwarder {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        let mut points = [0u8; 8];
        let mask = (1u32 << hook::POINT_ROUTE) | (1u32 << hook::POINT_REWRITE);
        points[..4].copy_from_slice(&mask.to_le_bytes());
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON);
        d.item(hook::tag::D_POINTS, &points);
    }
}

impl Hook for Forwarder {
    fn on(&self, h: &Host, point: u32, view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        Observer.on(h, point, view, out)
    }
}

mod forwarder_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, Forwarder, name: "hooks-test-forwarder");
}

#[test]
fn a_gate_that_works_on_the_request_document_is_asked_there_alone() {
    let def = "  guard: { module: hooks-test-forwarder, kind: gate, prompt: ro }\n";
    let hooks = opened(def).expect("hooks open");
    assert!(hooks.has_route_work(None, &["guard"]));
    assert!(!hooks.has_send_work(&["guard"]), "never asked twice");
}

#[test]
fn a_hooks_metrics_reach_the_hooks_scope_and_its_status() {
    let def =
        "  scoped: { module: hooks-test-wire-screen, kind: gate, prompt: ro, phase: [send] }\n";
    let hooks = opened(def).expect("hooks open");
    assert_eq!(sent_through((&hooks, "scoped"), "pools", b"none"), None);
    let mut families = crate::metrics::registry().default_families();
    families.retain(crate::metrics::of_hooks);
    assert!(families.iter().any(|f| f.name == "screened_total"));
    let mine =
        r#"{"name":"screened_total","type":"counter","value":1,"labels":{"verdict":"clean"}}"#;
    assert_eq!(crate::metrics::hook_samples_json("scoped"), mine);
    assert_eq!(crate::metrics::hook_samples_json("other"), "");

    // A reload that keeps the hook keeps its series; a configuration without it serves none.
    let reloaded = opened(def).expect("hooks reopen");
    drop(hooks);
    assert_eq!(crate::metrics::hook_samples_json("scoped"), mine);
    drop(reloaded);
    assert_eq!(crate::metrics::hook_samples_json("scoped"), "");
}

#[test]
fn output_gate_rewrite_and_refusal_wipe_secure_vec() {
    let _capturing = crate::lock_of(&CAPTURING);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio");
    let local = tokio::task::LocalSet::new();
    let t_img = busbar_host::admit(
        busbar_host::Linked {
            alias: "hooks-test-dummy-transport",
            plugin: &dummy_transport_fx::PLUGIN,
        },
        0,
    )
    .expect("admit transport");
    let h_img = busbar_host::admit(
        busbar_host::Linked {
            alias: "hooks-test-rewriting",
            plugin: &rewriting_hook_fx::PLUGIN,
        },
        1,
    )
    .expect("admit hook");
    let yaml = "\
config_version: 1
auth:
  chain: [anonymous]
hooks:
  rw_out:
    module: hooks-test-rewriting
    kind: gate
    stages: [output]
    prompt: rw
  ro_out:
    module: hooks-test-rewriting
    kind: gate
    stages: [output]
    prompt: ro
";
    let settled = busbar_config::load::read(yaml).expect("config");
    let transport = Arc::new(Transport::open(&t_img, "listen").expect("transport"));
    let opening = Opening::new(transport, Arc::new(settled.outbound.clone()), None);
    let hooks = HookRuntime::open(&[h_img], &settled, &opening, None).expect("hooks open");

    rt.block_on(local.run_until(async {
        let meta = HookMeta {
            plane: "decisions",
            provider: "opa",
            direction: "output",
            origin: "opa",
            destination: "client",
            message_kind: Some(hook::MESSAGE_TEXT),
        };
        let mut body =
            busbar_plugin_sdk::secure::SecureVec::from(b"{\"card\":\"4111\"}".as_slice());
        let changed = hooks
            .gate_output(
                (&["rw_out"], None),
                ("decisions", "application/json", "/v1/decide"),
                &[],
                &mut body,
                true,
                meta,
            )
            .await
            .expect("rw rewrite succeeds");
        assert!(changed);
        assert_eq!(body.as_slice(), b"{\"card\":\"[MASKED]\"}");
        // The gate call drops buffers of its own, so the replacement is counted apart from it.
        let mut replaced = busbar_plugin_sdk::secure::SecureVec::from(b"4111".as_slice());
        let next = busbar_plugin_sdk::secure::SecureVec::from(b"[MASKED]".as_slice());
        let before_replace = busbar_plugin_sdk::secure::wipe_counts().1;
        crate::hooks::GateBuf::replace(&mut replaced, next);
        assert_eq!(
            busbar_plugin_sdk::secure::wipe_counts().1 - before_replace,
            1,
            "rewriting a SecureVec must wipe the replaced allocation"
        );
        let before_drop = busbar_plugin_sdk::secure::wipe_counts().1;
        drop(body);
        assert_eq!(
            busbar_plugin_sdk::secure::wipe_counts().1 - before_drop,
            1,
            "dropping rewritten SecureVec must wipe the replacement allocation"
        );

        let mut refused =
            busbar_plugin_sdk::secure::SecureVec::from(b"{\"card\":\"4111\"}".as_slice());
        assert!(hooks
            .gate_output(
                (&["ro_out"], None),
                ("decisions", "application/json", "/v1/decide"),
                &[],
                &mut refused,
                true,
                meta,
            )
            .await
            .is_err());
        let before_refused = busbar_plugin_sdk::secure::wipe_counts().1;
        drop(refused);
        assert_eq!(
            busbar_plugin_sdk::secure::wipe_counts().1 - before_refused,
            1,
            "dropping refused SecureVec must wipe its payload"
        );
    }));
}
