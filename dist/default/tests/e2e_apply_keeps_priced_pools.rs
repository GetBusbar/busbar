// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY + CONSOLE LIVE: an applied config is the serving config (docs/admin-api.md, `POST
//! /config/apply`). The Console applies the BOOTED documents back with only their `groups`
//! changed; the engine must keep serving every priced model and pool exactly as boot did: the same
//! upstream, the same lane, the same exact price, the same model and pool counts in its own log,
//! and a healthy data listener. A second apply and a reload of the unchanged file change nothing
//! either.
//!
//! Every fact here crossed a socket: the real binary on a written deployment, a scripted provider
//! on loopback, and the operator's own reads.

#![cfg(unix)]

mod common;
mod e2e_support;

use std::time::{Duration, Instant};

use e2e_support::{bearer, chat_answer, post_json, send, Deployment, Node, Reply, Scripted};
use e2e_support::{ADMIN_TOKEN, WAIT};
use serde_json::Value;

/// The model the rate card prices: the only lane any call here may be billed under.
const MODEL: &str = "apply-priced-model";
/// The pool over [`MODEL`].
const POOL: &str = "apply-priced-pool";
/// The provider, keyless on a loopback stand-in upstream (as the kit's live engine runs one).
const PROVIDER: &str = "live-upstream";
/// The rate card's per-token prices, in micro-units (`input_utok`, `output_utok`).
const INPUT_UTOK: u128 = 2000;
const OUTPUT_UTOK: u128 = 8000;
/// What the stand-in upstream reports for every call.
const PROMPT_TOKENS: u64 = 7;
const COMPLETION_TOKENS: u64 = 3;
/// What the node's log states for the configuration every phase serves.
const COUNTS: &str = "busbar: 1 models, 1 pools";
/// The governance groups the Console's applies carry (one, then two), each with its own budget.
const GROUP: &str = "apply-group-1";
const SECOND_GROUP: &str = "apply-group-2";

/// The rate card and fees of the `pools:` block: the model priced per token (an unwritten write
/// tier at the input rate, as 1.5.5 billed it), every open class explicit 0, no flat fee.
fn rate_card() -> String {
    format!(
        "  rate_card:\n    {MODEL}: {{ units: {{ input: {INPUT_UTOK}, output: {OUTPUT_UTOK}, \
         cache_read: 0, cache_write: {INPUT_UTOK}, search_units: 0, classifications: 0, \
         web_fetch_requests: 0, unitemized_tokens: 0, \
         images: 0, audio_ms: 0, guardrail_automated_reasoning_policies: 0, \
         guardrail_automated_reasoning_policy_units: 0, guardrail_content_policy_image_units: 0, \
         guardrail_content_policy_units: 0, guardrail_contextual_grounding_policy_units: 0, \
         guardrail_sensitive_information_policy_free_units: 0, \
         guardrail_sensitive_information_policy_units: 0, guardrail_topic_policy_units: 0, \
         guardrail_word_policy_units: 0 }} }}\n  fees: {{ per_request: 0 }}\n"
    )
}

/// One served call's exact price, in micro-units.
fn per_call() -> u128 {
    u128::from(PROMPT_TOKENS) * INPUT_UTOK + u128::from(COMPLETION_TOKENS) * OUTPUT_UTOK
}

/// A decimal integer written as a JSON number or as a string.
fn exact(value: &Value) -> Option<u128> {
    value
        .as_u64()
        .map(u128::from)
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

/// An answer's JSON body, read here (the support module's own JSON type is not this file's concern).
fn body(reply: &Reply) -> Value {
    serde_json::from_slice(&reply.body)
        .unwrap_or_else(|_| panic!("the answer is JSON: {} {}", reply.status, reply.text()))
}

/// One operator request on the admin listener carrying these extra headers.
fn operator(node: &Node, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let authorization = bearer(ADMIN_TOKEN);
    let mut all = vec![
        ("Authorization", authorization.as_str()),
        ("Content-Type", "application/json"),
    ];
    all.extend_from_slice(headers);
    send(node.admin, method, path, &all, body)
}

/// The key the operator mints through the admin API, as the Console does before traffic: its
/// `/keys` id and the token a caller presents.
struct Key {
    id: String,
    token: String,
}

fn mint(node: &Node, name: &str) -> Key {
    // Key access is deny by default (ARCH-DECISIONS section 7): the key is granted every pool.
    let spec = serde_json::json!({ "name": name, "allowed_pools": ["*"] }).to_string();
    let reply = operator(node, "POST", "/api/v1/admin/keys", &[], spec.as_bytes());
    assert!(
        reply.status < 300,
        "the operator mints a key: {} {}",
        reply.status,
        reply.text()
    );
    let minted = body(&reply);
    let field = |name: &str| {
        minted[name]
            .as_str()
            .unwrap_or_else(|| panic!("a minted key states its `{name}`: {minted}"))
            .to_owned()
    };
    Key {
        id: field("id"),
        token: field("token"),
    }
}

/// Every `busbar: N models, M pools` line the node has logged, oldest first.
fn count_lines(node: &Node) -> Vec<String> {
    node.log()
        .lines()
        .filter_map(|line| {
            let at = line.find("busbar: ")?;
            let rest = &line[at..];
            (rest.contains(" models, ") && rest.trim_end().ends_with(" pools"))
                .then(|| rest.trim_end().to_owned())
        })
        .collect()
}

/// The topology the operator reads back: `GET /config`'s `models`, `pools` and `providers`, and
/// the config ETag it carries.
fn topology(node: &Node) -> (String, String) {
    let reply = operator(node, "GET", "/api/v1/admin/config", &[], b"");
    assert_eq!(reply.status, 200, "the config read: {}", reply.text());
    let etag = reply
        .header("etag")
        .unwrap_or_else(|| {
            panic!(
                "the config read carries the config ETag: {:?}",
                reply.headers
            )
        })
        .to_owned();
    let config = body(&reply);
    let shape = format!(
        "models={} pools={} providers={}",
        config["models"], config["pools"], config["providers"]
    );
    (shape, etag)
}

/// The booted `config.yaml` and `providers.yaml` as JSON, carrying exactly `groups`: what the
/// Console sends (it reads the engine's own files and replaces `groups`).
fn booted_documents(node: &Node, groups: &[&str]) -> Vec<u8> {
    let config_path = node.config_path();
    let read = |path: &std::path::Path| -> serde_json::Value {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("the node's own {} reads: {e}", path.display()));
        busbar_contract::yaml::from_str(&text)
            .unwrap_or_else(|e| panic!("the node's own {} is YAML: {e}", path.display()))
    };
    let mut config = read(&config_path);
    let providers = read(&config_path.with_file_name("providers.yaml"));
    let table: serde_json::Map<String, serde_json::Value> = groups
        .iter()
        .map(|group| {
            (
                (*group).to_owned(),
                serde_json::json!({ "limits": [ { "budget": 100_000_000, "per": "day" } ] }),
            )
        })
        .collect();
    config
        .as_object_mut()
        .expect("the booted config is a mapping")
        .insert("groups".to_owned(), serde_json::Value::Object(table));
    serde_json::to_vec(&serde_json::json!({ "config": config, "providers": providers }))
        .expect("the apply body")
}

/// One chat call naming `target` (the model or the pool): it must be served.
fn priced_call(node: &Node, key: &Key, target: &str, phase: &str) {
    let chat = format!(r#"{{"model":"{target}","messages":[{{"role":"user","content":"ping"}}]}}"#);
    let reply = post_json(
        node.data,
        "/v1/chat/completions",
        &key.token,
        chat.as_bytes(),
    );
    assert_eq!(
        reply.status,
        200,
        "{phase}: the priced call to `{target}` is served: {}",
        reply.text()
    );
}

/// Wait until the usage read files `calls` requests in all, then hold every figure to the rate
/// card's exact price under the one model lane. A refused read (409 unpriced) is the fault.
fn assert_priced(node: &Node, key: &Key, calls: usize, phase: &str) {
    let want = per_call() * calls as u128;
    let deadline = Instant::now() + WAIT;
    let usage = loop {
        let reply = operator(node, "GET", "/api/v1/admin/usage", &[], b"");
        assert_eq!(
            reply.status,
            200,
            "{phase}: the usage read prices every served call: {}",
            reply.text()
        );
        let usage = body(&reply);
        if exact(&usage["total"]["requests"]) == Some(calls as u128) {
            break usage;
        }
        assert!(
            Instant::now() < deadline,
            "{phase}: the engine never filed {calls} requests: {usage}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(
        exact(&usage["total"]["spend_micros"]),
        Some(want),
        "{phase}: the spend is the rate card's exact price: {usage}"
    );
    let models = usage["by_member"].as_array().expect("by_member rows");
    assert_eq!(
        models.len(),
        1,
        "{phase}: every call is filed under the one model lane: {usage}"
    );
    let row = models.iter().next().expect("the one model row");
    assert_eq!(row["member"].as_str(), Some(MODEL), "{phase}: {usage}");
    assert_eq!(
        exact(&row["requests"]),
        Some(calls as u128),
        "{phase}: {usage}"
    );
    assert_eq!(exact(&row["spend_micros"]), Some(want), "{phase}: {usage}");
    let key_row = usage["by_key"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row["id"].as_str() == Some(key.id.as_str()))
        })
        .unwrap_or_else(|| panic!("{phase}: the key's row: {usage}"));
    assert_eq!(
        exact(&key_row["spend_micros"]),
        Some(want),
        "{phase}: the key's spend is the exact price: {usage}"
    );
}

/// Every served unit of the key has its sealed record (its audit line): none is left waiting for
/// one across a rebuild.
fn assert_sealed(node: &Node, key: &Key, calls: usize, phase: &str) {
    let path = format!("/api/v1/admin/records?key={}&limit=1000", key.id);
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = operator(node, "GET", &path, &[], b"");
        assert_eq!(
            reply.status,
            200,
            "{phase}: the records read: {}",
            reply.text()
        );
        let records = body(&reply);
        let sealed = records["items"]
            .as_array()
            .unwrap_or_else(|| panic!("{phase}: a records page has items: {records}"))
            .len();
        if sealed == calls {
            return;
        }
        assert!(
            sealed < calls && Instant::now() < deadline,
            "{phase}: {calls} served unit(s) of the key, {sealed} sealed: {records}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Serve one call to the model and one to the pool, then prove every served call so far reached
/// the one upstream once and is priced exactly; the data listener stays healthy.
fn serve_and_price(node: &Node, key: &Key, upstream: &Scripted, served: &mut usize, phase: &str) {
    priced_call(node, key, MODEL, phase);
    priced_call(node, key, POOL, phase);
    *served += 2;
    assert_eq!(
        upstream.posts("chat/completions"),
        *served,
        "{phase}: every priced call reached the one upstream once"
    );
    assert_priced(node, key, *served, phase);
    assert_sealed(node, key, *served, phase);
    let health = send(node.data, "GET", "/healthz", &[], b"");
    assert_eq!(
        health.status,
        200,
        "{phase}: the data listener is healthy: {}",
        health.text()
    );
}

/// After a change the node rebuilt: it logged at least one new count line, and every new one
/// states what boot stated; the operator reads the same topology back.
fn assert_same_as_boot(node: &Node, logged_before: usize, booted: &str, phase: &str) {
    let lines = count_lines(node);
    let fresh = &lines[logged_before.min(lines.len())..];
    assert!(
        !fresh.is_empty(),
        "{phase}: the rebuild logged its model and pool counts: {lines:?}"
    );
    assert!(
        fresh.iter().all(|line| line == COUNTS),
        "{phase}: the rebuild states the boot counts ({COUNTS}): {fresh:?}"
    );
    let (shape, _) = topology(node);
    assert_eq!(
        shape, booted,
        "{phase}: the operator reads the boot topology back"
    );
}

#[test]
fn e2e_apply_keeps_priced_pools_served_and_priced_as_booted() {
    assert_eq!(per_call(), 38_000, "the fixture's own arithmetic");
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = Deployment::new("apply-keeps-pools")
        .keyless_provider(PROVIDER, "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    {MODEL}:\n      provider: {PROVIDER}\n  \
             {POOL}:\n    members:\n      - {{ model: {MODEL} }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback stand-in upstream\" }}\n{}",
            rate_card()
        ))
        .boot();

    // Boot: the counts the node states, and the topology the operator reads.
    let boot_lines = count_lines(&node);
    assert_eq!(
        boot_lines.last().map(String::as_str),
        Some(COUNTS),
        "boot states one model and one pool: {boot_lines:?}"
    );
    let (booted, _) = topology(&node);

    // (1) The key the Console mints, and a priced call before any change.
    let key = mint(&node, "apply-keeps-pools");
    let mut served = 0;
    serve_and_price(&node, &key, &upstream, &mut served, "boot");

    // (2) + (3) The Console's apply: the booted documents with one group, under the read ETag.
    for (phase, groups) in [
        ("first apply", &[GROUP][..]),
        ("second apply", &[GROUP, SECOND_GROUP][..]),
    ] {
        let logged = count_lines(&node).len();
        let (_, etag) = topology(&node);
        // The Console sends the read's ETag in `If-Match`.
        let sent = booted_documents(&node, groups);
        let reply = operator(
            &node,
            "POST",
            "/api/v1/admin/config/apply",
            &[("If-Match", etag.as_str())],
            &sent,
        );
        assert_eq!(
            reply.status,
            200,
            "{phase}: applied: {} (sent {})",
            reply.text(),
            String::from_utf8_lossy(&sent)
        );
        assert_eq!(
            body(&reply)["applied"].as_bool(),
            Some(true),
            "{phase}: {}",
            reply.text()
        );
        assert_same_as_boot(&node, logged, &booted, phase);
        serve_and_price(&node, &key, &upstream, &mut served, phase);
    }

    // (4) A reload of the unchanged file: back to disk truth, which serves the same.
    let logged = count_lines(&node).len();
    let reply = operator(&node, "POST", "/api/v1/admin/config/reload", &[], b"");
    assert_eq!(reply.status, 200, "reload: {}", reply.text());
    assert_same_as_boot(&node, logged, &booted, "reload");
    serve_and_price(&node, &key, &upstream, &mut served, "reload");
}
