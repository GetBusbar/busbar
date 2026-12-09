// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY PROMISED (PROOF-MONEY-GROUPS): what the dev site promises about group limits, the flat
//! fee, label attribution and the group usage read, proven on the real binary with exact amounts
//! (integers of the ledger's unit: minor units, hundredths of the cost unit; no float, no
//! tolerance). Every fact crossed a socket: the real binary on a written deployment, a scripted
//! provider on loopback, and the operator's own reads.
//!
//! The site's sentences, quoted (marketing 6faa57f), and what proves each:
//!
//! C47, docs/guides/governance.mdx:165-188: "Every request walks the chain **up** and enforces
//! **every** limit of **every** ancestor (AND, atomically)." "A `child_default` on a parent is the
//! per-head template stamped onto each user leaf auto-provisioned under it (nearest ancestor
//! wins). Setting `enabled: false` **freezes** a group (every request through it is rejected while
//! its history is kept)." Existing real-binary proofs: `e2e_budget_refusal.rs` (one group's
//! request, token, budget and concurrency caps refuse before dispatch and charge nothing) and
//! `e2e_admin_groups.rs` (a mint auto-provisions a leaf, with no template). Neither walks a chain,
//! freezes a group or stamps a template, so here:
//! [`e2e_money_promised_a_grandparents_cap_refuses_a_leafs_call_before_the_plane_and_nothing_is_held`],
//! [`e2e_money_promised_a_disabled_parent_refuses_its_descendants_calls_and_charges_nothing`],
//! [`e2e_money_promised_a_leaf_minted_under_a_child_default_carries_the_stamped_limits`].
//!
//! C48, docs/guides/governance.mdx:9-16: "Request admission and flat-fee charging are atomic on
//! that node. Final token usage arrives after execution, so admitted work can exceed a usage or
//! budget threshold." "Budget | Admission uses current spend and request fee; token cost follows
//! usage | Per node". governance.mdx:271: "the store is hydrated once at boot for crash recovery
//! and written to one-way after that". docs/deploy/binary.md:221: "A cluster-shared store plugin
//! (`postgres` or `valkey`) shares keys and the token ledger, but every limit is still checked
//! from each node's own counters, so between flushes N nodes can admit up to about N times a
//! configured cap". Existing proofs price one call exactly (`e2e_native_units_priced.rs`,
//! `e2e_llm_usage_priced.rs`, `e2e_1_5_5_fee_migrates.rs` for the flat fee) but none races the
//! fee against a cap or reads the ledger back from a durable store, so here:
//! [`e2e_money_promised_concurrent_calls_against_a_fee_budget_admit_exactly_k_and_the_store_keeps_k_prices`].
//!
//! C58, usecases/governance.astro:23: "Label keys by team, project, environment, or customer so
//! usage can be attributed to the dimensions you manage." No existing proof. The admin API offers
//! the label as a key filter (`GET /keys?label=<k>:<v>`) and the usage per key: here
//! [`e2e_money_promised_spend_is_attributed_to_the_labels_set_at_key_issue`].
//!
//! C59, getting-started.astro:135-148: `GET /api/v1/admin/groups/demo/usage` answers
//! `{ "group", "enabled", "buckets": [ { "window", "requests", "tokens", "spend_cents",
//! "requests_cap" } ], "as_of" }`. `e2e_checkpoint_settles.rs` reads one budget bucket's
//! `spend_cents`; no test holds the documented shape or sums it to the ledger, so here:
//! [`e2e_money_promised_the_group_usage_read_answers_the_documented_buckets_summing_to_the_ledger`].
//! ARCH-E14 (D4b) moved `/usage` to classes; the group read keeps its bucket shape, which is what
//! is held here: no field is asserted beyond the documented ones.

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
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier, Condvar, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{
    bearer, chat_answer, post_json, send, Deployment, Key, Node, Reply, Scripted, ADMIN_TOKEN, WAIT,
};

/// The model every call names, the one lane the rate card prices.
const MODEL: &str = "money-model";
/// The pool every call names, over [`MODEL`] alone: the one pool every key here is granted.
const POOL: &str = "money";
/// What the scripted provider reports for every call.
const PROMPT_TOKENS: u64 = 3;
const COMPLETION_TOKENS: u64 = 2;
/// The rate card's per-token price, in micro-units, for input and output alike: a call of five
/// tokens costs 20,000 micro-units, exactly two minor units, so no figure is truncated.
const UTOK: u64 = 4000;
/// Micro-units per minor unit.
const MICROS_PER_CENT: u64 = 10_000;
/// One served call's token price in minor units.
const CALL_CENTS: u64 = 2;

/// The SHA-256 of [`ADMIN_TOKEN`]: the admin-tokens plugin's `settings: {sha256}`, as
/// `e2e_support` writes it for every node it boots (the durable node here is written by hand).
const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// The fixture's own arithmetic: the rate card prices one call at [`CALL_CENTS`] exactly.
fn assert_call_price() {
    let micros = (PROMPT_TOKENS + COMPLETION_TOKENS) * UTOK;
    assert_eq!(
        micros,
        CALL_CENTS * MICROS_PER_CENT,
        "the fixture's own arithmetic"
    );
}

/// One OpenAI chat request naming [`POOL`].
fn chat() -> Vec<u8> {
    json!({ "model": POOL, "messages": [{ "role": "user", "content": "hi" }] })
        .to_string()
        .into_bytes()
}

/// The llm plane's block: [`MODEL`] at provider `mock`, the pool over it, the model priced per
/// token (every declared class priced) and this flat fee per request, in minor units.
fn pools_section(fee_cents: u64) -> String {
    format!(
        "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  \
         {POOL}:\n    members:\n      - {{ model: {MODEL} }}\n  \
         insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
         rate_card:\n{}  fees: {{ per_request: {fee_cents} }}\n",
        common::llm_card::lane(MODEL, UTOK, UTOK)
    )
}

/// A memory-store node: one keyless OpenAI provider at `upstream_url`, [`pools_section`] with no
/// fee, and this `groups:` block.
fn governed(tag: &str, upstream_url: &str, groups: &str) -> Node {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", upstream_url)
        .section(&pools_section(0))
        .section(groups)
        .boot()
}

/// One operator request on the admin listener at `admin`.
fn operator(admin: u16, method: &str, path: &str, body: Option<&Value>) -> Reply {
    let body = body.map(Value::to_string).unwrap_or_default();
    let authorization = bearer(ADMIN_TOKEN);
    send(
        admin,
        method,
        path,
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
        ],
        body.as_bytes(),
    )
}

/// Mint a key granted [`POOL`] alone, with these extra fields (`group`, `parent`, `labels`).
fn mint(admin: u16, name: &str, extra: Value) -> Key {
    let mut spec = json!({ "name": name, "allowed_pools": [POOL] });
    if let Some(fields) = extra.as_object() {
        for (field, value) in fields.iter() {
            spec[field] = value.clone();
        }
    }
    let reply = operator(admin, "POST", "/api/v1/admin/keys", Some(&spec));
    assert!(
        reply.status < 300,
        "the operator mints a key: {} {}",
        reply.status,
        reply.text()
    );
    let minted = reply.json();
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

/// What a key has been charged, as the operator reads it: its requests and its spend.
#[derive(Debug, Clone, PartialEq)]
struct Charged {
    requests: Value,
    spend_cents: Value,
}

fn charged(admin: u16, key: &Key) -> Charged {
    let reply = operator(
        admin,
        "GET",
        &format!("/api/v1/admin/keys/{}/usage", key.id),
        None,
    );
    assert_eq!(reply.status, 200, "the key's usage read: {}", reply.text());
    let usage = reply.json();
    Charged {
        requests: usage["requests"].clone(),
        spend_cents: usage["spend_cents"].clone(),
    }
}

/// The key's charges once its usage shows `requests` served requests and `cents` of spend: usage
/// lands after the answer, so a test waits for it. Only a broken node reaches the wait's end.
fn charged_after(admin: u16, key: &Key, requests: u64, cents: u64) -> Charged {
    let deadline = Instant::now() + WAIT;
    loop {
        let now = charged(admin, key);
        if now.requests.as_u64().is_some_and(|filed| filed >= requests)
            && now.spend_cents.as_u64().is_some_and(|spent| spent >= cents)
        {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "the key's {requests} request(s) and {cents} cent(s) never landed in its usage: {now:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One served call on a fresh key bound to no group, waited for until it lands in that key's
/// usage. Usage is written in the order it is handed over, so once this call has landed, whatever
/// an earlier refusal handed over has landed too.
fn barrier(node: &Node, tag: &str) {
    let key = mint(node.admin, &format!("{tag}-barrier"), json!({}));
    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(served.status, 200, "the barrier call: {}", served.text());
    charged_after(node.admin, &key, 1, CALL_CENTS);
}

/// The group's usage read, answered 200.
fn group_usage(admin: u16, group: &str) -> Value {
    let reply = operator(
        admin,
        "GET",
        &format!("/api/v1/admin/groups/{group}/usage"),
        None,
    );
    assert_eq!(
        reply.status,
        200,
        "the group `{group}`'s usage read: {}",
        reply.text()
    );
    reply.json()
}

/// The group's one bucket of `window`: a read with no such bucket fails here.
fn bucket(usage: &Value, window: &str) -> Value {
    usage["buckets"]
        .as_array()
        .unwrap_or_else(|| panic!("the group usage read states its buckets: {usage}"))
        .iter()
        .find(|bucket| bucket["window"].as_str() == Some(window))
        .cloned()
        .unwrap_or_else(|| panic!("the group usage read has a `{window}` bucket: {usage}"))
}

/// C47: only the grandparent's cap is small. The leaf's first call is served; the call that would
/// exceed the grandparent's budget is refused 429 naming the grandparent, before the plane, and
/// nothing of it is held anywhere in the chain: every level's bucket and the key read exactly the
/// one served call.
#[test]
fn e2e_money_promised_a_grandparents_cap_refuses_a_leafs_call_before_the_plane_and_nothing_is_held()
{
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    // A budget of one minor unit at the root: one call costs two, so the next is refused there.
    // The team and the leaf could pay for five hundred calls each.
    let node = governed(
        "money-chain",
        &upstream.url(""),
        "groups:\n  org:\n    limits:\n      - { budget: 1, per: day }\n  \
         team:\n    parent: org\n    limits:\n      - { budget: 1000, per: day }\n  \
         user:\n    parent: team\n    limits:\n      - { budget: 1000, per: day }\n",
    );
    let key = mint(node.admin, "money-chain", json!({ "group": "user" }));

    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        served.status,
        200,
        "the leaf's first call: {}",
        served.text()
    );
    let before = charged_after(node.admin, &key, 1, CALL_CENTS);
    assert_eq!(
        before,
        Charged {
            requests: json!(1),
            spend_cents: json!(CALL_CENTS)
        },
        "the served call's exact price"
    );

    let refused = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        refused.status,
        429,
        "over the grandparent's budget: {}",
        refused.text()
    );
    assert!(
        refused
            .text()
            .contains("group 'org' budget per day exhausted"),
        "the refusal names the grandparent's bucket: {}",
        refused.text()
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        1,
        "a refused call reached the provider"
    );

    barrier(&node, "after-chain");
    assert_eq!(
        charged(node.admin, &key),
        before,
        "the refused call charged the key"
    );
    for group in ["user", "team", "org"] {
        let day = bucket(&group_usage(node.admin, group), "day");
        assert_eq!(
            day["requests"],
            json!(1),
            "group `{group}` holds only the served request: {day}"
        );
        assert_eq!(
            day["spend_cents"],
            json!(CALL_CENTS),
            "group `{group}` holds only the served call's exact price: {day}"
        );
    }
}

/// C47: `enabled: false` freezes a group. A key bound to a leaf under the frozen parent is refused
/// 403 naming the frozen group, before the plane; the key and the leaf are charged nothing.
#[test]
fn e2e_money_promised_a_disabled_parent_refuses_its_descendants_calls_and_charges_nothing() {
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = governed(
        "money-frozen",
        &upstream.url(""),
        "groups:\n  team:\n    enabled: false\n    limits:\n      - { budget: 1000, per: day }\n  \
         user:\n    parent: team\n    limits:\n      - { budget: 1000, per: day }\n",
    );
    let key = mint(node.admin, "money-frozen", json!({ "group": "user" }));

    let refused = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        refused.status,
        403,
        "a call through a frozen group: {}",
        refused.text()
    );
    assert!(
        refused.text().contains("group 'team' is disabled"),
        "the refusal names the frozen group: {}",
        refused.text()
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        0,
        "a call through a frozen group reached the provider"
    );

    barrier(&node, "after-frozen");
    assert_eq!(
        charged(node.admin, &key),
        Charged {
            requests: json!(0),
            spend_cents: json!(0)
        },
        "the refused call charged the key"
    );
    for group in ["user", "team"] {
        let day = bucket(&group_usage(node.admin, group), "day");
        assert_eq!(
            (day["requests"].clone(), day["spend_cents"].clone()),
            (json!(0), json!(0)),
            "group `{group}` holds nothing of the refused call: {day}"
        );
    }
    let frozen = group_usage(node.admin, "team");
    assert_eq!(
        frozen["enabled"],
        json!(false),
        "the usage read states the freeze: {frozen}"
    );
}

/// C47: a key minted under a parent with `child_default` auto-provisions its leaf carrying the
/// stamped limits, and the stamped cap is enforced on that leaf: one request a day, the second
/// refused 429 naming the leaf, before the plane.
#[test]
fn e2e_money_promised_a_leaf_minted_under_a_child_default_carries_the_stamped_limits() {
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = governed(
        "money-template",
        &upstream.url(""),
        "groups:\n  team:\n    limits:\n      - { budget: 1000, per: day }\n    \
         child_default:\n      limits:\n        - { requests: 1, per: day }\n",
    );
    let key = mint(
        node.admin,
        "money-template",
        json!({ "group": "alice", "parent": "team" }),
    );

    let leaf = operator(node.admin, "GET", "/api/v1/admin/groups/alice", None);
    assert_eq!(
        leaf.status,
        200,
        "the auto-provisioned leaf: {}",
        leaf.text()
    );
    let leaf = leaf.json();
    assert_eq!(leaf["parent"], json!("team"), "the leaf's parent: {leaf}");
    assert_eq!(
        leaf["limits"],
        json!([{ "metric": "requests", "amount": 1, "per": "day" }]),
        "the leaf carries exactly the stamped limits: {leaf}"
    );

    let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        served.status,
        200,
        "the leaf's one request: {}",
        served.text()
    );
    let before = charged_after(node.admin, &key, 1, CALL_CENTS);

    let refused = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
    assert_eq!(
        refused.status,
        429,
        "over the stamped cap: {}",
        refused.text()
    );
    assert!(
        refused.text().contains("group 'alice': requests per day"),
        "the refusal names the leaf's stamped bucket: {}",
        refused.text()
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        1,
        "a refused call reached the provider"
    );
    barrier(&node, "after-template");
    assert_eq!(
        charged(node.admin, &key),
        before,
        "the refused call charged the key"
    );
}

/// C58: two keys issued with different labels. The label selects its key, and the usage of the
/// key under each label is that key's exact spend.
#[test]
fn e2e_money_promised_spend_is_attributed_to_the_labels_set_at_key_issue() {
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = governed("money-labels", &upstream.url(""), "");
    let alpha = mint(
        node.admin,
        "money-alpha",
        json!({ "labels": { "team": "alpha", "customer": "acme" } }),
    );
    let beta = mint(
        node.admin,
        "money-beta",
        json!({ "labels": { "team": "beta", "customer": "acme" } }),
    );

    for (key, calls) in [(&alpha, 1u64), (&beta, 2u64)] {
        for _ in 0..calls {
            let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
            assert_eq!(served.status, 200, "a labelled call: {}", served.text());
        }
    }

    for (label, key, calls) in [("team:alpha", &alpha, 1u64), ("team:beta", &beta, 2u64)] {
        let listed = operator(
            node.admin,
            "GET",
            &format!("/api/v1/admin/keys?label={label}"),
            None,
        );
        assert_eq!(
            listed.status,
            200,
            "the keys under `{label}`: {}",
            listed.text()
        );
        let listed = listed.json();
        let ids: Vec<String> = listed["items"]
            .as_array()
            .unwrap_or_else(|| panic!("a key page has items: {listed}"))
            .iter()
            .map(|item| item["id"].as_str().unwrap_or_default().to_owned())
            .collect();
        assert_eq!(
            ids,
            vec![key.id.clone()],
            "the label `{label}` selects its key alone: {listed}"
        );
        assert_eq!(
            charged_after(node.admin, key, calls, calls * CALL_CENTS),
            Charged {
                requests: json!(calls),
                spend_cents: json!(calls * CALL_CENTS)
            },
            "the spend under `{label}` is its key's exact spend"
        );
    }

    let shared = operator(
        node.admin,
        "GET",
        "/api/v1/admin/keys?label=customer:acme",
        None,
    );
    assert_eq!(
        shared.status,
        200,
        "the keys under customer:acme: {}",
        shared.text()
    );
    let shared = shared.json();
    let mut ids: Vec<String> = shared["items"]
        .as_array()
        .unwrap_or_else(|| panic!("a key page has items: {shared}"))
        .iter()
        .map(|item| item["id"].as_str().unwrap_or_default().to_owned())
        .collect();
    ids.sort();
    let mut want = vec![alpha.id.clone(), beta.id.clone()];
    want.sort();
    assert_eq!(ids, want, "a label both keys carry selects both: {shared}");
    let total: u64 = [&alpha, &beta]
        .iter()
        .map(|key| {
            charged(node.admin, key)
                .spend_cents
                .as_u64()
                .expect("spend is an integer")
        })
        .sum();
    assert_eq!(
        total,
        3 * CALL_CENTS,
        "the spend under customer:acme is the two keys' exact sum"
    );
}

/// C59: the group usage read answers the documented shape (`group`, `enabled`, `buckets` of
/// `window`, `requests`, `spend_cents`, `requests_cap`, and `as_of`), and its spend is the
/// ledger's: the sum of the group's keys' exact spend.
#[test]
fn e2e_money_promised_the_group_usage_read_answers_the_documented_buckets_summing_to_the_ledger() {
    assert_call_price();
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = governed(
        "money-group-usage",
        &upstream.url(""),
        "groups:\n  demo:\n    limits:\n      - { requests: 5, per: day }\n",
    );
    let one = mint(node.admin, "money-demo-one", json!({ "group": "demo" }));
    let two = mint(node.admin, "money-demo-two", json!({ "group": "demo" }));
    for (key, calls) in [(&one, 1u64), (&two, 2u64)] {
        for _ in 0..calls {
            let served = post_json(node.data, "/v1/chat/completions", &key.token, &chat());
            assert_eq!(served.status, 200, "a demo call: {}", served.text());
        }
    }
    let ledger: u64 = [(&one, 1u64), (&two, 2u64)]
        .iter()
        .map(|(key, calls)| {
            charged_after(node.admin, key, *calls, calls * CALL_CENTS)
                .spend_cents
                .as_u64()
                .expect("spend is an integer")
        })
        .sum();
    assert_eq!(ledger, 3 * CALL_CENTS, "the keys' exact spend");

    let usage = group_usage(node.admin, "demo");
    assert_eq!(
        usage["group"],
        json!("demo"),
        "the group is echoed: {usage}"
    );
    assert_eq!(
        usage["enabled"],
        json!(true),
        "the group is enabled: {usage}"
    );
    assert!(
        usage["as_of"].as_u64().is_some(),
        "the read states its instant: {usage}"
    );
    let buckets = usage["buckets"]
        .as_array()
        .unwrap_or_else(|| panic!("the read states its buckets: {usage}"));
    assert_eq!(
        buckets.len(),
        1,
        "one bucket per enforcement window: {usage}"
    );
    let day = bucket(&usage, "day");
    assert_eq!(day["window"], json!("day"), "{day}");
    assert_eq!(day["requests"], json!(3), "the admitted requests: {day}");
    assert_eq!(day["requests_cap"], json!(5), "the bucket's cap: {day}");
    assert_eq!(
        day["spend_cents"].as_u64(),
        Some(ledger),
        "the bucket's spend is the ledger's exact total: {day}"
    );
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

/// A deployment directory shared by the boots of one durable store; removed when the test ends.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One boot of the real binary over the durable store staged in a [`Dir`].
struct Durable {
    child: common::boot::Reap,
    data: u16,
    admin: u16,
    log: PathBuf,
}

impl Durable {
    /// Write the deployment over the staged SQLite store (the same providers, the same pools and
    /// groups as a memory node, new ports) and start the binary until both listeners serve.
    fn boot(dir: &Path, name: &str, upstream_url: &str, sections: &str) -> Durable {
        let (data, admin) = (common::boot::free_port(), common::boot::free_port());
        std::fs::write(
            dir.join("providers.yaml"),
            format!(
                "mock:\n  protocol: openai\n  base_url: \"{upstream_url}\"\n  error_map: {{}}\n"
            ),
        )
        .expect("write providers.yaml");
        let config = dir.join("config.yaml");
        std::fs::write(
            &config,
            format!(
                "config_version: 1\nlisten: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\"\n\
                 listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
                 admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
                 admin_require_mtls: false\nplugins: {plugins}\nstore: {store}\n\
                 public_url: \"http://127.0.0.1:{data}\"\n\
                 identity-providers:\n  admin-tokens:\n    module: admin-tokens\n    \
                 settings: {{ sha256: \"{ADMIN_TOKEN_SHA256}\" }}\n\
                 auth:\n  chain: [keys]\n  signing_key: {{ file: \"{signing}\" }}\n  \
                 admin_auth: [admin-tokens]\n\
                 providers:\n  mock:\n    api_key: none\n    allow_private: true\n{sections}",
                plugins = common::plugins::trusted_config_document(&dir.join("plugins")),
                store = common::fresh_namespace::selection(dir).expect("the staged Store selection"),
                signing = dir.join("signing.key").display(),
            ),
        )
        .expect("write config.yaml");
        let log = dir.join(format!("{name}.log"));
        let out = std::fs::File::create(&log).expect("the node's log");
        let mut child = common::boot::Reap(
            Command::new(common::boot::exe())
                .current_dir(dir)
                .env("BUSBAR_CONFIG", &config)
                .env_remove("BUSBAR_PROVIDERS")
                .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
                .env("RUST_LOG", "info")
                .env(
                    common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
                    common::credentials::harness_release_key_hex(),
                )
                .stdin(Stdio::null())
                .stdout(out.try_clone().expect("the node's log, twice"))
                .stderr(out)
                .spawn()
                .expect("spawn busbar"),
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            if let Some(status) = child.try_wait().expect("poll busbar") {
                panic!("busbar exited before serving ({status:?}):\n{text}");
            }
            if common::boot::log_shows_data_and_admin_listening(&text)
                && common::boot::healthz_answers(data)
            {
                return Durable {
                    child,
                    data,
                    admin,
                    log,
                };
            }
            assert!(Instant::now() < deadline, "busbar never served:\n{text}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Stop the node the way an operator does, with SIGTERM, and wait for it to exit.
    fn stop(mut self) {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(self.child.id().to_string())
            .status();
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.child.try_wait().expect("poll busbar").is_none() {
            assert!(
                Instant::now() < deadline,
                "busbar did not stop on SIGTERM:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// C48: the flat fee is charged atomically with admission. The group's daily budget is exactly
/// K fees; N > K calls arrive at once and are held at the provider, so no token cost has landed
/// while they are judged. Exactly K are admitted (and reach the provider), never K+1; the other
/// N-K are refused 429 naming the budget, before the plane. Once the K answers land, the key, the
/// group and, after a clean stop and a fresh boot over the same durable store, the store's own
/// ledger each hold exactly K times one call's price (its fee plus its tokens): admitted work may
/// pass the budget by its token cost, as the site says, and by nothing else.
#[test]
fn e2e_money_promised_concurrent_calls_against_a_fee_budget_admit_exactly_k_and_the_store_keeps_k_prices(
) {
    /// The flat fee, in minor units.
    const FEE_CENTS: u64 = 5;
    /// The calls the budget admits.
    const K: u64 = 3;
    /// The calls that arrive at once.
    const N: u64 = 8;
    /// One admitted call's whole price: its fee plus its tokens.
    const PRICE_CENTS: u64 = FEE_CENTS + CALL_CENTS;
    assert_call_price();

    let dir = Dir(std::env::temp_dir().join(format!(
        "busbar-e2e-money-durable-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    )));
    std::fs::create_dir_all(dir.0.join("plugins")).expect("the deployment's directory");
    common::fresh_namespace::stage(&dir.0);
    common::chat_spend::signing_key(&dir.0);
    let sections = format!(
        "{}groups:\n  metered:\n    limits:\n      - {{ budget: {}, per: day }}\n",
        pools_section(FEE_CENTS),
        K * FEE_CENTS
    );

    let upstream = Held::start();
    let node = Durable::boot(&dir.0, "first", &upstream.url(), &sections);
    let key = mint(node.admin, "money-race", json!({ "group": "metered" }));

    let start = Arc::new(Barrier::new(N as usize));
    let (answered, answers) = mpsc::channel::<Reply>();
    let callers: Vec<_> = (0..N)
        .map(|_| {
            let (data, token) = (node.data, key.token.clone());
            let (start, answered) = (Arc::clone(&start), answered.clone());
            std::thread::spawn(move || {
                start.wait();
                let reply = post_json(data, "/v1/chat/completions", &token, &chat());
                let _ = answered.send(reply);
            })
        })
        .collect();
    drop(answered);

    // Every call is judged while the admitted ones are held: wait until each call has either
    // reached the provider or been answered.
    let mut refused = Vec::new();
    let deadline = Instant::now() + WAIT;
    while (upstream.posts() + refused.len()) < N as usize {
        if let Ok(reply) = answers.recv_timeout(Duration::from_millis(50)) {
            refused.push(reply);
        }
        assert!(
            Instant::now() < deadline,
            "not every call was judged: {} reached the provider, {} answered\n{}",
            upstream.posts(),
            refused.len(),
            node.log()
        );
    }
    assert_eq!(
        upstream.posts() as u64,
        K,
        "the budget admits exactly K calls, never K+1"
    );
    for reply in &refused {
        assert_eq!(
            reply.status,
            429,
            "a call over the budget: {}",
            reply.text()
        );
        assert!(
            reply
                .text()
                .contains("group 'metered' budget per day exhausted"),
            "the refusal names the budget: {}",
            reply.text()
        );
    }

    upstream.release();
    for caller in callers {
        caller.join().expect("a caller");
    }
    let served: Vec<Reply> = answers.iter().collect();
    assert_eq!(served.len() as u64, K, "the admitted calls are answered");
    for reply in &served {
        assert_eq!(reply.status, 200, "an admitted call: {}", reply.text());
    }
    assert_eq!(
        upstream.posts() as u64,
        K,
        "a refused call reached the provider"
    );

    let want = Charged {
        requests: json!(K),
        spend_cents: json!(K * PRICE_CENTS),
    };
    assert_eq!(
        charged_after(node.admin, &key, K, K * PRICE_CENTS),
        want,
        "exactly K fees and K token prices are charged"
    );
    let day = bucket(&group_usage(node.admin, "metered"), "day");
    assert_eq!(
        (day["requests"].clone(), day["spend_cents"].clone()),
        (json!(K), json!(K * PRICE_CENTS)),
        "the group holds exactly K prices: {day}"
    );
    node.stop();

    // The store's own ledger, read by a node that has only what the store holds.
    let again = Durable::boot(&dir.0, "second", &upstream.url(), &sections);
    assert_eq!(
        charged(again.admin, &key),
        want,
        "the durable store holds exactly K prices for the key\n{}",
        again.log()
    );
    let day = bucket(&group_usage(again.admin, "metered"), "day");
    assert_eq!(
        (day["requests"].clone(), day["spend_cents"].clone()),
        (json!(K), json!(K * PRICE_CENTS)),
        "the durable store holds exactly K prices for the group: {day}"
    );
    drop(again);
}
