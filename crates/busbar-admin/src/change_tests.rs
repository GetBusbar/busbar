// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the wire helpers, the shared judgement, a publication and a stream do.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use busbar_engine::{Chain, Link, Node};
use busbar_host::carriers::Respond;
use busbar_host::errors::quote;
use busbar_plugin_sdk::json::{self, SchemaCheck, Value};
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer as _};

use super::contract_tests::{admin_key, admin_of, call, parsed};
use crate::tests::{test_call, WriteConfig};
use crate::trust::{expire, Held};
use crate::wire;
use crate::Admin;

fn settled(source: &str) -> busbar_config::Settled {
    busbar_config::load::read(source).expect("settled")
}

#[test]
fn a_route_is_decoded_segment_by_segment() {
    let ok = |route: &str| wire::decoded(route).unwrap_or_else(|a| panic!("{route}: {}", a.status));
    assert_eq!(ok("/groups/user%3Aa%20b"), "/groups/user:a b");
    assert_eq!(ok("/groups/a%2525"), "/groups/a%25", "decoded once only");
    let target = "/hooks/h/attachments/pools.meta%2Fllama";
    assert_eq!(ok(target), "/hooks/h/attachments/pools.meta/llama");
    for bad in [
        "/keys/a%2Fb",
        "/keys/%",
        "/keys/%4",
        "/keys/%0a",
        "/keys/%c3",
    ] {
        assert_eq!(wire::decoded(bad).expect_err(bad).status, 400, "{bad}");
    }
}

#[test]
fn a_request_id_and_trace_are_echoed_only_when_well_formed() {
    let head = |pairs: &[(&str, &str)]| {
        let mut head = Reply::new();
        for (name, value) in pairs {
            head.put_pair(g::PAIR, name, value.as_bytes())
                .expect("field");
        }
        head.as_bytes().to_vec()
    };
    let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let good = head(&[("x-request-id", "job:7"), ("traceparent", trace)]);
    let echoed = wire::echoed(Records::new(&good), "r_1");
    assert_eq!(echoed[0], ("x-client-request-id".into(), b"job:7".to_vec()));
    let line = String::from_utf8(echoed[1].1.clone()).expect("text");
    assert!(line.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
    assert!(line.ends_with("-01") && line != trace, "a span of its own");
    let zero = trace.replace("4bf92f3577b34da6a3ce929d0e0e4736", &"0".repeat(32));
    let bad = head(&[("x-request-id", "a b"), ("traceparent", &zero)]);
    assert!(wire::echoed(Records::new(&bad), "r_1").is_empty());
}

#[test]
fn one_judgement_refuses_an_unknown_verb_and_a_malformed_group() {
    let role = |verb: &str| {
        let source = format!(
            "config_version: 1\nidentity-providers:\n  corp: {{module: oidc}}\nauth:\n  chain: [anonymous]\n  \
             role_bindings:\n    corp:\n      dev: {{verbs: [{verb}]}}\n"
        );
        crate::judge(&settled(&source))
    };
    assert!(role("get_audit").is_empty());
    let why = role("get_adit").join("; ");
    assert!(why.contains("get_adit"), "{why}");
    let group = "config_version: 1\nauth: {chain: [anonymous]}\ngroups:\n  t: {parnet: x}\n";
    let why = crate::judge(&settled(group)).join("; ");
    assert!(why.contains("groups.t"), "{why}");
}

#[test]
fn a_publication_is_reported_once_and_a_refused_one_never() {
    let config = WriteConfig::new("");
    let doc = settled(&config.source);
    let signer = busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("a signer");
    let node = Node::default().signing(signer);
    node.remint(doc.minting());
    let seen = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&seen);
    let refuse = AtomicBool::new(true);
    let chain = Chain(vec![Link::Keys]);
    let admin = Admin::new(Arc::new(node), chain, &doc, "1.6.0", false)
        .rebuilding(move |_| {
            if refuse.swap(false, Ordering::Relaxed) {
                return Err(vec!["not this one".to_owned()]);
            }
            Ok((Vec::new(), Chain(Vec::new()), Chain(vec![Link::Keys])))
        })
        .published(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
        });
    let asked = busbar_engine::authn::Mint {
        name: "k".into(),
        admin: Some("full".into()),
        ..Default::default()
    };
    let (_, token) = admin.node.keys().mint(asked).expect("mints");
    let rt = busbar_host::rt::current_thread().expect("rt");
    let put = || {
        let body = r#"{"limits":{"request_body_read_timeout_secs":20}}"#;
        let path = "/api/v1/admin/config/settings";
        test_call(&admin, &rt, &token, "PUT", path, body.as_bytes())
    };
    let (status, body) = put();
    assert_eq!(status, 400, "{body}");
    assert_eq!(seen.load(Ordering::Relaxed), 0, "refused");
    let (status, body) = put();
    assert_eq!(status, 200, "{body}");
    assert_eq!(seen.load(Ordering::Relaxed), 1);
}

#[test]
fn an_unsettled_idempotency_key_outlives_the_replay_window() {
    let id = |n: &str| ("op".to_owned(), n.to_owned());
    let mut held = BTreeMap::from([
        (id("open"), Held::pending(0, [1; 32])),
        (id("lost"), Held::unresolved(0, 0, [2; 32])),
    ]);
    expire(&mut held, 1_000_000, 86_400);
    assert_eq!(held.len(), 2, "neither may be executed again unseen");
}

#[derive(Default)]
struct Seen(String);

impl Respond for Seen {
    fn emit(&mut self, _: u32, _: u32, parts: &[&[u8]]) -> Result<(), String> {
        for part in parts {
            self.0.push_str(&String::from_utf8_lossy(part));
        }
        Ok(())
    }
    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn cut(&mut self) {}
}

#[test]
fn a_stream_closes_once_its_credential_no_longer_stands() {
    let rt = busbar_host::rt::current_thread().expect("rt");
    let node = Node::default();
    let mut out = Seen::default();
    rt.block_on(async {
        let opened = crate::streams::open(&node, "/audit/stream", "", None).await;
        let feed = opened.and_then(|a| a.stream).expect("a feed");
        let gone = || -> Result<(), (&'static str, &'static str)> {
            Err(("unauthorized", "the credential no longer stands"))
        };
        crate::streams::serve(&node, *feed, "r_1", &gone, &mut out).await;
    });
    assert!(out.0.contains(r#""reason":"unauthorized""#), "{}", out.0);
}

#[test]
fn serve_flushes_head_immediately_before_waiting_for_events() {
    use busbar_plugin_sdk::transport as t;
    let rt = busbar_host::rt::current_thread().expect("rt");
    let node = Node::default();
    node.stop();
    #[derive(Default)]
    struct TraceCap {
        events: Vec<&'static str>,
    }
    impl Respond for TraceCap {
        fn emit(&mut self, flags: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
            if flags & t::E_HEAD != 0 {
                self.events.push("head");
            }
            if flags & t::E_BODY != 0 {
                self.events.push("body");
            }
            Ok(())
        }
        async fn flush(&mut self) -> Result<(), String> {
            self.events.push("flush");
            Ok(())
        }
        fn cut(&mut self) {}
    }
    let mut cap = TraceCap::default();
    rt.block_on(async {
        let opened = crate::streams::open(&node, "/audit/stream", "", None).await;
        let feed = opened.and_then(|a| a.stream).expect("a feed");
        crate::streams::serve(&node, *feed, "r_head", &|| Ok(()), &mut cap).await;
    });
    assert!(
        cap.events.len() >= 2 && cap.events[0] == "head" && cap.events[1] == "flush",
        "expected immediate flush after E_HEAD, got {:?}",
        cap.events
    );
}

/// `v` as the JSON Schema subset the checker reads: no `x-` marks, no `format`, references into `$defs`.
fn schema_text(v: &Value) -> String {
    if let Some(object) = v.as_object() {
        let members: Vec<String> = object
            .iter()
            .filter(|(k, v)| !k.starts_with("x-") && !(*k == "format" && v.as_str().is_some()))
            .map(|(k, v)| format!("{}:{}", quote(k), schema_text(v)))
            .collect();
        return format!("{{{}}}", members.join(","));
    }
    if let Some(items) = v.as_array() {
        let items: Vec<String> = items.iter().map(schema_text).collect();
        return format!("[{}]", items.join(","));
    }
    let text = json::to_string(v).expect("a scalar");
    text.replace("#/components/schemas/", "#/$defs/")
}

/// The served document's schema of the `200` answer of `GET path`, with the definitions it reaches.
fn answer_schema(doc: &Value, path: &str) -> SchemaCheck {
    let answers = &doc["paths"][format!("/api/v1/admin{path}").as_str()]["get"]["responses"];
    let schema = schema_text(&answers["200"]["content"]["application/json"]["schema"]);
    let mut defs: Vec<(String, String)> = Vec::new();
    let mut texts = vec![schema.clone()];
    while let Some(text) = texts.pop() {
        for rest in text.split("#/$defs/").skip(1) {
            let name = rest.split('"').next().unwrap_or("").to_owned();
            if !defs.iter().any(|(n, _)| *n == name) {
                let def = schema_text(&doc["components"]["schemas"][name.as_str()]);
                texts.push(def.clone());
                defs.push((name, def));
            }
        }
    }
    let defs: Vec<String> = defs
        .iter()
        .map(|(n, d)| format!("{}:{d}", quote(n)))
        .collect();
    let whole = format!(r#"{{"allOf":[{schema}],"$defs":{{{}}}}}"#, defs.join(","));
    SchemaCheck::new(whole.as_bytes()).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn served_answers_match_the_served_document() {
    let doc = parsed(&crate::openapi::OPENAPI);
    let source =
        "config_version: 1\nproviders: {}\nauth: {chain: [keys]}\nstore: {module: memory}\n\
                  identity-providers:\n  corp: {module: oidc}\nhooks:\n  h: {module: m}\n\
                  pools:\n  hooks: [h]\ngroups:\n  team: {}\n";
    let mut admin = admin_of(source, None);
    admin.instances = crate::control::instances(&[], source);
    let (id, token) = admin_key(&admin, "full", None);
    let audience = r#"{"name":"bound","audience":"https://mcp.example/mcp"}"#;
    let (_, bound) = call(&admin, &token, "POST", "/keys", audience);
    let bound = parsed(&bound)["id"].as_str().expect("id").to_owned();
    let retired = format!("/keys/{bound}");
    let (_, view) = call(&admin, &token, "GET", &retired, "");
    assert!(
        view.contains(r#""aud":"https://mcp.example/mcp""#),
        "{view}"
    );
    call(&admin, &token, "POST", &format!("{retired}/revoke"), "");
    let key = format!("/keys/{id}");
    for (path, route) in [
        ("/auth", "/auth"),
        ("/admin-auth", "/admin-auth"),
        ("/whoami", "/whoami"),
        ("/info", "/info"),
        ("/keys", "/keys"),
        ("/keys/{id}", key.as_str()),
        ("/keys/{id}", retired.as_str()),
        ("/hooks", "/hooks"),
        ("/hooks/{name}", "/hooks/h"),
        ("/hooks/{name}/health", "/hooks/h/health"),
        ("/hooks/{name}/schema", "/hooks/h/schema"),
        ("/hooks/{name}/status", "/hooks/h/status"),
        ("/kinds", "/kinds"),
        ("/kinds/{kind}/instances", "/kinds/core/instances"),
        ("/kinds/{kind}/instances", "/kinds/auth/instances"),
        (
            "/kinds/{kind}/instances/{id}",
            "/kinds/core/instances/process",
        ),
        (
            "/kinds/{kind}/instances/{id}",
            "/kinds/core/instances/routing",
        ),
        (
            "/kinds/{kind}/instances/{id}",
            "/kinds/core/instances/durability",
        ),
        (
            "/kinds/{kind}/instances/{id}",
            "/kinds/core/instances/trust",
        ),
        ("/kinds/{kind}/instances/{id}", "/kinds/auth/instances/corp"),
        ("/kinds/{kind}/instances/{id}", "/kinds/hook/instances/h"),
        (
            "/kinds/{kind}/instances/{id}",
            "/kinds/store/instances/store",
        ),
    ] {
        let (status, body) = call(&admin, &token, "GET", route, "");
        assert_eq!(status, 200, "{route}: {body}");
        if let Err(why) = answer_schema(&doc, path).validate(body.as_bytes()) {
            panic!("{route}: {why}: {body}");
        }
    }
}
