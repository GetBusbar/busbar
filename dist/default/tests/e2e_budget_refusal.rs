// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY: a group's caps refuse before dispatch. A request over its group's request, token, money
//! (`budget`) or concurrency cap is answered 429 naming the bucket it ran out of, with the wait to
//! the window's roll where the window rolls; the provider is never dialled and the key is charged
//! nothing: its requests, tokens and spend read the same after the refusal as before it.
//!
//! Every fact here crossed a socket: the real binary on a written deployment, a scripted provider
//! on loopback, and the operator's own reads.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{chat_answer, post_json, Deployment, Key, Node, Reply, Scripted, WAIT};

/// The model every call names, the one lane the rate card prices.
const MODEL: &str = "budget-model";
/// The pool every call names, over [`MODEL`] alone: the one pool every key here is granted.
const POOL: &str = "budget";
/// What the scripted provider reports for every call.
const PROMPT_TOKENS: u64 = 3;
const COMPLETION_TOKENS: u64 = 2;
/// The rate card's per-token price, in micro-units, for input and output alike: a call of five
/// tokens costs 20,000 micro-units, exactly two minor units (cents), so no figure is truncated.
const UTOK: u64 = 4000;
/// One served call's price in minor units (hundredths of the cost unit).
const CALL_CENTS: u64 = 2;
/// The seconds in the `day` window every windowed cap here uses.
const DAY_SECS: u64 = 86_400;

/// One OpenAI chat request naming [`POOL`].
fn chat() -> Vec<u8> {
    json!({ "model": POOL, "messages": [{ "role": "user", "content": "hi" }] })
        .to_string()
        .into_bytes()
}

/// A key granted [`POOL`] and nothing else, bound to `group` when one is named.
fn mint(node: &Node, name: &str, group: Option<&str>) -> Key {
    let mut spec = json!({ "name": name, "allowed_pools": [POOL] });
    if let Some(group) = group {
        spec["group"] = json!(group);
    }
    node.mint(&spec)
}

/// The fixture's own arithmetic: the rate card prices one call at [`CALL_CENTS`] exactly.
fn assert_call_price() {
    let micros = (PROMPT_TOKENS + COMPLETION_TOKENS) * UTOK;
    assert_eq!(micros, CALL_CENTS * 10_000, "the fixture's own arithmetic");
}

/// The deployment every test here boots: one keyless OpenAI provider at `upstream`, the model
/// priced per token (every declared class priced, no flat fee), the group `capped` holding the one
/// cap under test, and no limit on any other key.
fn capped(tag: &str, upstream_url: &str, cap: &str) -> Node {
    governed(
        tag,
        upstream_url,
        &format!("groups:\n  capped:\n    limits:\n      - {cap}\n"),
    )
}

/// [`capped`]'s deployment with the `groups` section written out whole.
fn governed(tag: &str, upstream_url: &str, groups: &str) -> Node {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", upstream_url)
        .section(&format!(
            "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  \
             {POOL}:\n    members:\n      - {{ model: {MODEL} }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}  fees: {{ per_request: 0 }}\n",
            common::llm_card::lane(MODEL, UTOK, UTOK)
        ))
        .section(groups)
        .boot()
}

/// What a key has been charged, as the operator reads it: its requests, its tokens and its spend.
#[derive(Debug, Clone, PartialEq)]
struct Charged {
    requests: Value,
    tokens: Value,
    spend_cents: Value,
}

fn charged(node: &Node, key: &Key) -> Charged {
    let reply = node.operator("GET", &format!("/api/v1/admin/keys/{}/usage", key.id), None);
    assert_eq!(reply.status, 200, "the key's usage read: {}", reply.text());
    let usage = reply.json();
    Charged {
        requests: usage["requests"].clone(),
        // The key usage read lists each unit's count under `units` (`{unit, count}`); this cap's unit
        // is the sum the plane declares, `tokens`.
        tokens: usage["units"]
            .as_array()
            .and_then(|units| units.iter().find(|entry| entry["unit"] == "tokens"))
            .map(|entry| entry["count"].clone())
            .unwrap_or_default(),
        spend_cents: usage["spend_cents"].clone(),
    }
}

/// The key's charges once its usage shows `requests` served requests: usage lands after the
/// answer, so a test waits for it. Only a broken node reaches the wait's end.
fn charged_after(node: &Node, key: &Key, requests: u64) -> Charged {
    let deadline = Instant::now() + WAIT;
    loop {
        let now = charged(node, key);
        if now.requests.as_u64().is_some_and(|filed| filed >= requests) {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "the key's {requests} request(s) never landed in its usage: {now:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// One served call on a fresh key bound to no group, waited for until it lands in that key's
/// usage. Usage is written in the order it is handed over, so once this call has landed, whatever
/// an earlier refusal handed over has landed too: a refusal's charge, if any, is readable now.
fn barrier(node: &Node, tag: &str) {
    let key = mint(node, &format!("{tag}-barrier"), None);
    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(served.status, 200, "the barrier call: {}", served.text());
    charged_after(node, &key, 1);
}

/// The refusal's `Retry-After`: whole seconds, at least one, never past the window's roll.
fn retry_after_within_the_day(refused: &Reply, sent: u64, answered: u64) -> u64 {
    let header = refused.header("retry-after").unwrap_or_else(|| {
        panic!(
            "a windowed refusal states Retry-After: {:?}",
            refused.headers
        )
    });
    let seconds: u64 = header
        .parse()
        .unwrap_or_else(|_| panic!("Retry-After is whole seconds: {header:?}"));
    assert!(
        (1..=DAY_SECS).contains(&seconds),
        "Retry-After waits for the day window's roll, no longer: {seconds}"
    );
    // Exact: the `day` window rolls at the next UTC midnight, so the wait is the whole seconds
    // from the request's own second to that midnight. The request was made between `sent` and
    // `answered`, so the wait lies between the figure at `answered` and the figure at `sent`.
    // Across a midnight inside that span the two figures straddle a roll: only the range holds.
    let to_roll = |unix: u64| DAY_SECS - unix % DAY_SECS;
    if sent / DAY_SECS == answered / DAY_SECS {
        assert!(
            (to_roll(answered)..=to_roll(sent)).contains(&seconds),
            "Retry-After is the seconds to the UTC-midnight roll: {seconds} not within {}..={} \
             (sent {sent}, answered {answered})",
            to_roll(answered),
            to_roll(sent)
        );
    }
    seconds
}

/// Whole seconds since the Unix epoch now.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs()
}

/// The shared tail of a windowed cap: `served` calls were made and charged; the next is refused
/// 429 naming `bucket` with a Retry-After, before any dial, and charges nothing.
fn refused_before_dispatch(node: &Node, upstream: &Scripted, key: &Key, served: u64, bucket: &str) {
    let before = charged_after(node, key, served);
    assert_eq!(
        before.requests,
        json!(served),
        "the served requests: {before:?}"
    );
    assert_eq!(
        before.spend_cents,
        json!(served * CALL_CENTS),
        "the served calls' exact price: {before:?}"
    );

    let sent = unix_now();
    let refused = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    let answered = unix_now();

    assert_eq!(refused.status, 429, "over the cap: {}", refused.text());
    assert!(
        refused.text().contains(bucket),
        "the refusal names the bucket `{bucket}`: {}",
        refused.text()
    );
    retry_after_within_the_day(&refused, sent, answered);
    assert_eq!(
        upstream.posts("chat/completions") as u64,
        served,
        "a refused request reached the provider"
    );

    barrier(node, "after-refusal");
    assert_eq!(
        charged(node, key),
        before,
        "the refused request charged the key"
    );
}

#[test]
fn e2e_budget_refusal_a_request_cap_refuses_before_dispatch_naming_its_bucket_and_charges_nothing()
{
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = capped(
        "budget-requests",
        &upstream.url(""),
        "{ requests: 1, per: day }",
    );
    let key = mint(&node, "budget-requests", Some("capped"));

    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        served.status,
        200,
        "the key's one request: {}",
        served.text()
    );

    refused_before_dispatch(
        &node,
        &upstream,
        &key,
        1,
        "group 'capped': requests per day",
    );
}

#[test]
fn e2e_budget_refusal_a_token_cap_refuses_before_dispatch_naming_its_bucket_and_charges_nothing() {
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    // One call reports five tokens: past the cap of four, so the next request is refused.
    let node = capped(
        "budget-tokens",
        &upstream.url(""),
        "{ tokens: 4, per: day }",
    );
    let key = mint(&node, "budget-tokens", Some("capped"));

    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        served.status,
        200,
        "the key's first request: {}",
        served.text()
    );

    refused_before_dispatch(&node, &upstream, &key, 1, "group 'capped': tokens per day");
}

#[test]
fn e2e_budget_refusal_a_money_cap_refuses_before_dispatch_naming_its_bucket_and_charges_nothing() {
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    // A budget of one minor unit: one call costs two, so the next request is refused.
    let node = capped("budget-money", &upstream.url(""), "{ budget: 1, per: day }");
    let key = mint(&node, "budget-money", Some("capped"));

    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        served.status,
        200,
        "the key's first request: {}",
        served.text()
    );

    refused_before_dispatch(&node, &upstream, &key, 1, "group 'capped' budget per day");
}

/// A provider that holds every answer until it is released, counting what reached it.
struct Held {
    port: u16,
    received: Arc<AtomicUsize>,
    released: Arc<(Mutex<bool>, Condvar)>,
}

impl Held {
    fn start() -> Held {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a holding far end");
        let port = listener.local_addr().expect("its address").port();
        let received = Arc::new(AtomicUsize::new(0));
        let released = Arc::new((Mutex::new(false), Condvar::new()));
        let (count, gate) = (Arc::clone(&received), Arc::clone(&released));
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (count, gate) = (Arc::clone(&count), Arc::clone(&gate));
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, _)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or("");
                    if line.starts_with("POST ") && line.contains("chat/completions") {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    let (open, opened) = &*gate;
                    let mut open = open.lock().expect("the release");
                    while !*open {
                        open = opened.wait(open).expect("the release");
                    }
                    drop(open);
                    common::upstream::respond(
                        &mut conn,
                        200,
                        &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS),
                    );
                });
            }
        });
        Held {
            port,
            received,
            released,
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn posts(&self) -> usize {
        self.received.load(Ordering::SeqCst)
    }

    /// Answer every held request and every later one at once.
    fn release(&self) {
        let (open, opened) = &*self.released;
        *open.lock().expect("the release") = true;
        opened.notify_all();
    }
}

#[test]
fn e2e_budget_refusal_a_concurrency_cap_refuses_before_dispatch_naming_its_bucket_and_charges_nothing(
) {
    assert_call_price();
    let upstream = Held::start();
    let node = capped("budget-concurrent", &upstream.url(), "{ concurrent: 1 }");
    let key = mint(&node, "budget-concurrent", Some("capped"));

    // The key's one in-flight request, held at the provider.
    let (data, token) = (node.data, key.token.clone());
    let in_flight =
        std::thread::spawn(move || post_json(data, "/v1/chat/completions", &token, &chat()));
    let deadline = Instant::now() + WAIT;
    while upstream.posts() < 1 {
        assert!(
            Instant::now() < deadline,
            "the first request never reached the provider"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let refused = post_json(node.data, "/v1/chat/completions", &key.token, &chat());

    assert_eq!(
        refused.status,
        429,
        "over the in-flight cap: {}",
        refused.text()
    );
    assert!(
        refused
            .text()
            .contains("group 'capped' is at its in-flight limit"),
        "the refusal names the bucket: {}",
        refused.text()
    );
    // An in-flight gauge has no roll: the refusal promises no wait (configuration.md, `concurrent`).
    assert_eq!(
        refused.header("retry-after"),
        None,
        "an in-flight refusal invents no wait: {:?}",
        refused.headers
    );
    assert_eq!(
        upstream.posts(),
        1,
        "a refused request reached the provider"
    );

    upstream.release();
    let first = in_flight.join().expect("the in-flight request");
    assert_eq!(first.status, 200, "the held request: {}", first.text());

    // The gauge is released once the answer's stream completes on the node, which may trail the
    // caller's last byte: the key's next request is served within the wait, and every request
    // refused meanwhile is the same 429 and reaches no provider. A gauge that is never released
    // fails here.
    let deadline = Instant::now() + WAIT;
    loop {
        let next = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
        if next.status == 200 {
            break;
        }
        assert_eq!(
            next.status,
            429,
            "after the in-flight request ended: {}",
            next.text()
        );
        assert_eq!(
            upstream.posts(),
            1,
            "a refused request reached the provider"
        );
        assert!(
            Instant::now() < deadline,
            "the in-flight gauge was never released: {}",
            next.text()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(
        upstream.posts(),
        2,
        "the served requests reached the provider"
    );

    barrier(&node, "after-concurrent");
    let after = charged_after(&node, &key, 2);
    assert_eq!(
        after.requests,
        json!(2),
        "only the served requests are charged: {after:?}"
    );
    assert_eq!(
        after.spend_cents,
        json!(2 * CALL_CENTS),
        "the served calls' exact price, nothing for the refused one: {after:?}"
    );
}

/// Group `g` as `config.yaml` spells it, so the operator can remove exactly it.
const GROUP_G: &str = "  g:\n    limits:\n      - { budget: 1000, per: day }\n";

/// v1.5.5 `LimitBlocked::MissingGroup` (crates/busbar/src/ingress/mod.rs:299-310), FAIL-CLOSED: a
/// key bound to a group the running config no longer has (the operator removed it and reloaded)
/// is not admitted. The answer is the caller protocol's quota answer (OpenAI: 429
/// `insufficient_quota`) naming the missing group in 1.5.5's words, never a 503 "no upstream":
/// the provider is never dialled and the key is charged nothing (ERR-CORE-group_missing).
#[test]
fn e2e_budget_refusal_a_key_whose_group_was_removed_is_refused_as_quota_naming_it_and_charges_nothing(
) {
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = governed(
        "budget-missing-group",
        &upstream.url(""),
        &format!("groups:\n{GROUP_G}  capped:\n    limits:\n      - {{ concurrent: 5 }}\n"),
    );
    let key = mint(&node, "budget-missing-group", Some("g"));

    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        served.status,
        200,
        "the bound key's request while `g` is configured: {}",
        served.text()
    );
    let before = charged_after(&node, &key, 1);

    // The operator removes `g` from config.yaml and reloads it.
    let path = node.config_path();
    let config = std::fs::read_to_string(&path).expect("the node's config.yaml");
    assert_eq!(config.matches(GROUP_G).count(), 1, "config.yaml: {config}");
    std::fs::write(&path, config.replace(GROUP_G, "")).expect("write config.yaml");
    let reloaded = node.operator("POST", "/api/v1/admin/config/reload", None);
    assert!(
        (200..300).contains(&reloaded.status),
        "the reload was not applied: {} {}\n{}",
        reloaded.status,
        reloaded.text(),
        node.log()
    );
    let gone = node.operator("GET", "/api/v1/admin/groups/g", None);
    assert_eq!(gone.status, 404, "`g` is gone: {}", gone.text());

    let refused = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        refused.status,
        429,
        "a key bound to a missing group is the quota answer (v1.5.5 MissingGroup): {}",
        refused.text()
    );
    let body = refused.json();
    assert_eq!(body["error"]["type"], "insufficient_quota", "{body}");
    assert_eq!(
        body["error"]["message"],
        "Your quota configuration is incomplete (group 'g' is not configured). Please contact \
         your administrator.",
        "{body}"
    );
    assert_eq!(
        refused.header("retry-after"),
        None,
        "no wait clears a missing group: {:?}",
        refused.headers
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        1,
        "a refused request reached the provider"
    );

    barrier(&node, "after-missing-group");
    assert_eq!(
        charged(&node, &key),
        before,
        "the refused request charged the key"
    );
}

/// v1.5.5 `governance_guard` (crates/busbar/src/ingress/mod.rs:376-390), ALL-OR-NOTHING pricing,
/// fail-closed arm: with a rate card in force, a keyed caller whose grant reaches the name it
/// asks for, naming a model no pool, model or rate holds, is answered 400
/// `invalid_request_error` "no configured rate for model '<name>'" (golden
/// `http.crosscut__unknown-path__openai-suffix`), never a 404, never served unpriced and never
/// dialled; the key is charged nothing (ERR-CORE-no_rate, EDG-no_rate_400).
#[test]
fn e2e_budget_refusal_an_unpriced_name_is_refused_no_rate_before_dispatch_and_charges_nothing() {
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = capped("budget-no-rate", &upstream.url(""), "{ concurrent: 5 }");
    let key = node.mint(&json!({ "name": "budget-no-rate", "allowed_pools": ["*"] }));

    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        served.status,
        200,
        "the key's priced request: {}",
        served.text()
    );
    let before = charged_after(&node, &key, 1);

    let ghost = json!({ "model": "ghost", "messages": [{ "role": "user", "content": "hi" }] })
        .to_string()
        .into_bytes();
    let refused = post_json(node.data, "/v1/chat/completions", &key.token, &ghost);
    assert_eq!(
        refused.status,
        400,
        "an unpriced name under a rate card is no_rate (v1.5.5): {}",
        refused.text()
    );
    assert_eq!(
        refused.json(),
        json!({ "error": {
            "code": null,
            "message": "no configured rate for model 'ghost'",
            "param": null,
            "type": "invalid_request_error"
        } }),
        "1.5.5's no_rate body, byte for byte"
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        1,
        "a refused request reached the provider"
    );

    barrier(&node, "after-no-rate");
    assert_eq!(
        charged(&node, &key),
        before,
        "the refused request charged the key"
    );
}

/// v1.5.5 `pool_authorized` (crates/busbar/src/ingress/mod.rs:21-37), run FIRST in
/// `governance_guard`: a keyed request naming what its `allowed_pools` does not reach is the
/// protocol-native 403 permission refusal, whether the name exists or not (goldens
/// `llm__*__request__out_of_scope`). An unknown name is answered exactly as a withheld known one,
/// so a key is never told whether a name it may not use exists; nothing is dialled and nothing is
/// charged.
#[test]
fn e2e_budget_refusal_an_unknown_name_outside_the_keys_grant_is_403_not_404_and_charges_nothing() {
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = capped(
        "budget-out-of-scope",
        &upstream.url(""),
        "{ concurrent: 5 }",
    );
    // Granted the pool `budget` alone: `budget-model` (a configured model, a known name) and
    // `ghost` (no configured name) are both outside its grant.
    let key = mint(&node, "budget-out-of-scope", None);
    let every = node.mint(&json!({ "name": "budget-every", "allowed_pools": ["*"] }));
    let named = |name: &str| {
        json!({ "model": name, "messages": [{ "role": "user", "content": "hi" }] })
            .to_string()
            .into_bytes()
    };

    // The granted half: the key's own pool is served.
    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        served.status,
        200,
        "the key's granted pool `{POOL}`: {}",
        served.text()
    );
    // `budget-model` is a known, servable name: a key granted every pool is served on it.
    let known = post_json(
        node.data,
        "/v1/chat/completions",
        &every.token,
        &named(MODEL),
    );
    assert_eq!(
        known.status,
        200,
        "`{MODEL}` exists and is served to a key that may use it: {}",
        known.text()
    );
    let before = charged_after(&node, &key, 1);

    let withheld = post_json(node.data, "/v1/chat/completions", &key.token, &named(MODEL));
    let ghost = post_json(
        node.data,
        "/v1/chat/completions",
        &key.token,
        &named("ghost"),
    );
    for (what, refused) in [("withheld known", &withheld), ("unknown", &ghost)] {
        assert_eq!(
            refused.status,
            403,
            "the {what} name, outside the key's grant, is refused as not permitted (v1.5.5): {}",
            refused.text()
        );
        assert_eq!(
            refused.json(),
            json!({ "error": {
                "code": null,
                "message": "Your API key does not have permission to access this resource.",
                "param": null,
                "type": "permission_error"
            } }),
            "the {what} name: 1.5.5's out_of_scope body"
        );
    }
    // Byte-identical: nothing in the answer tells a known name the key may not use from a name
    // that does not exist. Only the date and the request's own id differ.
    let stable = |reply: &Reply| -> Vec<(String, String)> {
        reply
            .headers
            .iter()
            .filter(|(name, _)| name != "date" && name != "x-request-id")
            .cloned()
            .collect()
    };
    assert_eq!(
        (ghost.status, &ghost.body),
        (withheld.status, &withheld.body),
        "the unknown and the withheld known name answer the same status and bytes"
    );
    assert_eq!(
        stable(&ghost),
        stable(&withheld),
        "the unknown and the withheld known name answer the same headers"
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        2,
        "a refused request reached the provider"
    );

    barrier(&node, "after-out-of-scope");
    assert_eq!(
        charged(&node, &key),
        before,
        "the refused requests charged the key"
    );
}
