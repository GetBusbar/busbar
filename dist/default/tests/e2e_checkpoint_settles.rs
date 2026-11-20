// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY: every unit a request opens settles. A unit's money checkpoint retires only once the
//! unit's one audit line is sealed (ONE-PATH step 6: every governed action is "audited into a
//! record you can read back later"; every native unit seals exactly one record, a refused one
//! included). A checkpoint that never resolves is money that is neither settled nor released: the
//! node logs "running money checkpoint remains unresolved" on every flush tick, forever.
//!
//! One request of each class the inbound table sends, each under its own key, through the real
//! binary: one served, one refused for the key's grant (403), one catalog read (the 502 family
//! while it lasts), and one admitted request no upstream can take (503: the only provider's
//! credential is never presented over plaintext). After each, once its record is readable and two
//! of the fixture's flush intervals have passed, the node stays quiet: no checkpoint remains
//! unresolved. Then the money reads: the group's budget holds exactly what the served call
//! settled, and nothing for the others.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;
mod e2e_support;

use std::time::{Duration, Instant};

use e2e_support::{
    bearer, chat_answer, post_json, send, Deployment, Key, Node, Scripted, ADMIN_TOKEN, WAIT,
};

/// The fixture's own `advanced.usage_flush_interval_ms`: the unit checkpoint flusher's tick.
const FLUSH_MS: u64 = 100;
/// What the node logs, every tick, for a money checkpoint that does not resolve.
const UNRESOLVED: &str = "remains unresolved";
/// The pool a served call names, over the keyless provider.
const SERVED: &str = "served";
/// The pool no upstream can take: its only provider is keyed, over plaintext.
const LOCKED: &str = "locked";
/// What the scripted provider reports for every call.
const PROMPT_TOKENS: u64 = 3;
const COMPLETION_TOKENS: u64 = 2;
/// The rate card's per-token price, in micro-units, for input and output alike: a call of five
/// tokens costs 20,000 micro-units, exactly two minor units (cents), so no figure is truncated.
const UTOK: u64 = 4000;
const CALL_CENTS: u64 = 2;
const CALL_MICROS: u64 = 20_000;
/// The group's daily budget, in minor units.
const BUDGET_CENTS: u64 = 1000;

fn rate_entry(model: &str) -> String {
    format!(
        "  {model}: {{ input_utok: {UTOK}, output_utok: {UTOK}, units: {{ \
         search_units: 0, classifications: 0, web_fetch_requests: 0, unitemized_tokens: 0, \
         images: 0, audio_ms: 0, guardrail_automated_reasoning_policies: 0, \
         guardrail_automated_reasoning_policy_units: 0, guardrail_content_policy_image_units: 0, \
         guardrail_content_policy_units: 0, guardrail_contextual_grounding_policy_units: 0, \
         guardrail_sensitive_information_policy_free_units: 0, \
         guardrail_sensitive_information_policy_units: 0, guardrail_topic_policy_units: 0, \
         guardrail_word_policy_units: 0 }} }}\n"
    )
}

fn chat(pool: &str) -> Vec<u8> {
    format!(r#"{{"model":"{pool}","messages":[{{"role":"user","content":"hi"}}]}}"#).into_bytes()
}

/// A decimal integer written as a JSON number or as a string, read from its JSON text.
fn exact(value: &impl std::fmt::Display) -> Option<u64> {
    value.to_string().trim_matches('"').parse().ok()
}

/// The operator mints a key from this JSON body; its `id` and `token` are read from the answer.
fn mint(node: &Node, body: &str) -> Key {
    let authorization = bearer(ADMIN_TOKEN);
    let reply = send(
        node.admin,
        "POST",
        "/api/v1/admin/keys",
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
        ],
        body.as_bytes(),
    );
    assert!(
        reply.status < 300,
        "the operator mints a key: {} {}",
        reply.status,
        reply.text()
    );
    let text = reply.text();
    let field = |name: &str| {
        text.split(&format!("\"{name}\":\""))
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| panic!("a minted key states its `{name}`: {text}"))
            .to_owned()
    };
    Key {
        id: field("id"),
        token: field("token"),
    }
}

fn flush_intervals(n: u64) {
    std::thread::sleep(Duration::from_millis(FLUSH_MS * n));
}

/// Waits until the key has `count` records: a unit's record is sealed after its answer. A unit
/// that never seals its record fails here, naming its class.
fn sealed(node: &Node, key: &Key, count: usize, class: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        let records = node.records_of(key);
        if records.len() >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{class}: the unit never sealed its record (sealed so far: {records:?})\n\
             --- node log tail:\n{}",
            tail(&node.log())
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn tail(log: &str) -> String {
    let lines: Vec<&str> = log.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

/// After `class`'s unit ended and its record is readable, two flush intervals pass, then the node
/// is watched for two more: a checkpoint still unresolved is logged on every tick, so a window
/// with no such line is a book with every terminal checkpoint retired.
fn settles(node: &Node, class: &str) {
    flush_intervals(2);
    let mark = node.log().len();
    flush_intervals(2);
    let log = node.log();
    let since: Vec<&str> = log[mark..]
        .lines()
        .filter(|line| line.contains(UNRESOLVED))
        .collect();
    assert!(
        since.is_empty(),
        "{class}: a money checkpoint never resolves after the unit ended:\n{}\n\
         --- node log tail:\n{}",
        since.join("\n"),
        tail(&log)
    );
}

#[test]
fn e2e_checkpoint_settles_every_request_class_and_the_budget_holds_exactly_what_settled() {
    assert_eq!(
        (PROMPT_TOKENS + COMPLETION_TOKENS) * UTOK,
        CALL_MICROS,
        "the fixture's own arithmetic"
    );
    assert_eq!(
        CALL_MICROS,
        CALL_CENTS * 10_000,
        "the fixture's own arithmetic"
    );
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = Deployment::new("checkpoint-settles")
        .keyless_provider("open", "openai", &upstream.url(""))
        // Keyed, over plaintext: its credential is never presented, so no member can take a call.
        .provider("shut", "openai", &upstream.url(""))
        .section("models:\n  served-model:\n    provider: open\n  locked-model:\n    provider: shut\n")
        .section(&format!(
            "pools:\n  {SERVED}:\n    members:\n      - {{ model: served-model }}\n  \
             {LOCKED}:\n    members:\n      - {{ model: locked-model }}\n"
        ))
        .section(
            "llm:\n  insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n",
        )
        .section(&format!(
            "rate_card:\n{}{}per_request_fee: 0\n",
            rate_entry("served-model"),
            rate_entry("locked-model")
        ))
        .section(&format!(
            "groups:\n  metered:\n    limits:\n      - {{ budget: {BUDGET_CENTS}, per: day }}\n"
        ))
        .section(&format!("advanced:\n  usage_flush_interval_ms: {FLUSH_MS}\n"))
        .boot();

    // Key access is deny by default: each key is granted, by name, the pools it may reach.
    let served_key = mint(
        &node,
        r#"{"name":"ckpt-served","group":"metered","allowed_pools":["served","locked"]}"#,
    );
    let refused_key = mint(
        &node,
        r#"{"name":"ckpt-refused","group":"metered","allowed_pools":["a-pool-no-request-names"]}"#,
    );
    let locked_key = mint(
        &node,
        r#"{"name":"ckpt-locked","group":"metered","allowed_pools":["served","locked"]}"#,
    );
    let catalog_key = mint(
        &node,
        r#"{"name":"ckpt-catalog","allowed_pools":["served","locked"]}"#,
    );

    // SERVED: the provider answers; the unit seals one completed record.
    let served = post_json(
        node.data,
        "/v1/chat/completions",
        &served_key.token,
        &chat(SERVED),
    );
    assert_eq!(served.status, 200, "served: {}", served.text());
    sealed(&node, &served_key, 1, "served");
    let records = node.records_of(&served_key);
    assert_eq!(
        records.len(),
        1,
        "served: one unit, one record: {records:?}"
    );
    settles(&node, "served");

    // REFUSED (403): the key's grant names nothing the request reaches. A unit it opened seals
    // one refused record with zero usage; it never seals more.
    let refused = post_json(
        node.data,
        "/v1/chat/completions",
        &refused_key.token,
        &chat(SERVED),
    );
    assert_eq!(refused.status, 403, "refused: {}", refused.text());
    settles(&node, "refused (403)");
    let records = node.records_of(&refused_key);
    assert!(
        records.len() <= 1
            && records
                .iter()
                .all(|record| record["usage"]["fee_count"] == 0),
        "refused (403): at most one refused record with no usage: {records:?}"
    );

    // CATALOG: GET /v1/models (the 502 family while it lasts). Whatever it answers, any unit it
    // opened settles.
    let authorization = bearer(&catalog_key.token);
    let catalog = send(
        node.data,
        "GET",
        "/v1/models",
        &[("Authorization", authorization.as_str())],
        b"",
    );
    settles(&node, &format!("catalog ({})", catalog.status));
    let records = node.records_of(&catalog_key);
    assert!(
        records.len() <= 1,
        "catalog ({}): one unit seals one record at most: {records:?}",
        catalog.status
    );

    // NO UPSTREAM (503): admitted, then no member can take it. The unit ran and ended refused:
    // it seals its one record with zero usage before its checkpoint is judged.
    let locked = post_json(
        node.data,
        "/v1/chat/completions",
        &locked_key.token,
        &chat(LOCKED),
    );
    assert_eq!(locked.status, 503, "no upstream: {}", locked.text());
    sealed(&node, &locked_key, 1, "no upstream (503)");
    let records = node.records_of(&locked_key);
    assert_eq!(
        records.len(),
        1,
        "no upstream (503): one unit, one record: {records:?}"
    );
    assert_eq!(
        records[0]["usage"]["fee_count"], 0,
        "no upstream (503): nothing billed: {records:?}"
    );
    settles(&node, "no upstream (503)");

    assert_eq!(
        upstream.posts("chat/completions"),
        1,
        "only the served call reached a provider"
    );

    // MONEY: what the group's budget holds is exactly what settled: the one served call.
    let usage = node.operator("GET", "/api/v1/admin/groups/metered/usage", None);
    assert_eq!(
        usage.status,
        200,
        "the group's usage read: {}",
        usage.text()
    );
    let usage = usage.json();
    // A JSON array indexed past its end reads `null`.
    let budget = (0usize..)
        .map(|at| &usage["buckets"][at])
        .take_while(|bucket| bucket.to_string() != "null")
        .find(|bucket| exact(&bucket["budget_cap"]) == Some(BUDGET_CENTS))
        .unwrap_or_else(|| panic!("the group's budget bucket: {usage}"));
    assert_eq!(
        exact(&budget["spend_cents"]),
        Some(CALL_CENTS),
        "the budget holds the served call's exact price, nothing for the others: {usage}"
    );
    assert_eq!(
        exact(&budget["budget_remaining_cents"]),
        Some(BUDGET_CENTS - CALL_CENTS),
        "{usage}"
    );
    for (key, cents) in [
        (&served_key, CALL_CENTS),
        (&refused_key, 0),
        (&locked_key, 0),
    ] {
        let reply = node.operator("GET", &format!("/api/v1/admin/keys/{}/usage", key.id), None);
        assert_eq!(reply.status, 200, "the key's usage read: {}", reply.text());
        let charged = reply.json();
        assert_eq!(
            exact(&charged["spend_cents"]),
            Some(cents),
            "key {} settled exactly: {charged}",
            key.id
        );
    }
    let total = node.operator("GET", "/api/v1/admin/usage", None);
    assert_eq!(total.status, 200, "the usage read: {}", total.text());
    let total = total.json();
    assert_eq!(
        exact(&total["total"]["spend_micros"]),
        Some(CALL_MICROS),
        "settled spend is the served call's exact price: {total}"
    );
    // And still quiet: nothing is left in custody.
    settles(&node, "the end");
}

/// The inbound table's own node, as its v1.5.5 half boots it: one keyed Anthropic provider over
/// plaintext (its credential is never presented), the model `test-model` and the pool `pool-a`, no
/// rate card. Its three no-upstream rows (V75 named pool path, V76 ad-hoc path, V77 catch-all)
/// are each admitted and answered 503; each unit's checkpoint settles.
#[test]
fn e2e_checkpoint_settles_the_inbound_tables_no_upstream_rows() {
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = Deployment::new("checkpoint-settles-table")
        .provider("mock", "anthropic", &upstream.url(""))
        .section("models:\n  test-model:\n    provider: mock\n")
        .section("pools:\n  pool-a:\n    members:\n      - { model: test-model }\n")
        .section(
            "llm:\n  insecure_transport: { accept: plaintext, reason: \"loopback test upstream\" }\n",
        )
        .boot();
    let key = mint(&node, r#"{"name":"table-good"}"#);
    let anthropic =
        br#"{"model":"test-model","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#;
    let openai = br#"{"model":"test-model","messages":[{"role":"user","content":"hi"}]}"#;
    for (row, path, body) in [
        ("V75", "/pool-a/v1/messages", &anthropic[..]),
        ("V76", "/mock/test-model/v1/messages", &anthropic[..]),
        ("V77", "/v1/chat/completions", &openai[..]),
    ] {
        let answered = post_json(node.data, path, &key.token, body);
        assert_eq!(answered.status, 503, "{row} {path}: {}", answered.text());
        settles(&node, &format!("{row} {path} (503)"));
    }
    assert_eq!(upstream.posts("messages") + upstream.posts("chat"), 0);
}
fn quiet_after(node: &Node, started: Instant) -> (usize, Duration) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut seen = 0;
    loop {
        let mark = node.log().len();
        flush_intervals(3);
        let fresh = node.log()[mark..].matches(UNRESOLVED).count();
        seen += fresh;
        if fresh == 0 || Instant::now() > deadline {
            return (seen, started.elapsed());
        }
    }
}

#[test]
fn e2e_checkpoint_settles_measure() {
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = Deployment::new("measure")
        .keyless_provider("open", "openai", &upstream.url(""))
        .provider("shut", "openai", &upstream.url(""))
        .section("models:\n  served-model:\n    provider: open\n  locked-model:\n    provider: shut\n")
        .section("pools:\n  served:\n    members:\n      - { model: served-model }\n  locked:\n    members:\n      - { model: locked-model }\n")
        .section("llm:\n  insecure_transport: { accept: plaintext, reason: \"loopback\" }\n")
        .boot();
    let key = mint(&node, r#"{"name":"m","allowed_pools":["served","locked"]}"#);
    let mut report = Vec::new();
    for (class, pool) in [
        ("served", "served"),
        ("503", "locked"),
        ("served2", "served"),
        ("503b", "locked"),
    ] {
        let start = Instant::now();
        let answered = post_json(node.data, "/v1/chat/completions", &key.token, &chat(pool));
        let (lines, took) = quiet_after(&node, start);
        report.push(format!(
            "{class}: status {} unresolved-lines {lines} quiet-after {took:?}",
            answered.status
        ));
    }
    let log = node.log();
    let last: Vec<&str> = log
        .lines()
        .filter(|l| l.contains(UNRESOLVED) || l.contains("native audit") || l.contains("ERROR"))
        .collect();
    panic!("MEASURE\n{}\n{}", report.join("\n"), last.join("\n"));
}
