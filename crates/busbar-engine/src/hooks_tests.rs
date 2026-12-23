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
use busbar_plugin_sdk::records::{tag as g, FactRec, FactTextRec, Out, Records, Writer as _};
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
