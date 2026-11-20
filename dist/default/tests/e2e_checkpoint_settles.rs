// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY: every unit a request opens settles. A unit's money checkpoint retires only once the
//! unit's one audit line is sealed (ONE-PATH step 6: every governed action is "audited into a
//! record you can read back later"; every native unit seals exactly one record, a refused one
//! included). A checkpoint judged before its line exists is money neither settled nor released:
//! the node logs "running money checkpoint remains unresolved" on every flush tick until the line
//! comes. The unit's end seals its line before its checkpoint is judged, so no such line is ever
//! logged.
//!
//! One request of each class the inbound table sends, each under its own key, through the real
//! binary: one served, one refused for the key's grant (403), one catalog read (the 502 family
//! while it lasts), and one admitted request no upstream can take (503: the only provider is keyed
//! and served in clear from a host that is not loopback, and a credential is never sent in clear
//! to such a host, whatever the acceptance says: docs/configuration.md "The plaintext rule",
//! BUSBAR-3146; it is refused before any connection). Two of the fixture's flush intervals after each
//! answer, the node has logged no unresolved checkpoint since the request, and each admitted
//! unit's record is readable. Then the money reads: the group's budget holds exactly what the
//! served call settled, and nothing for the others.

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
    bearer, chat_answer, closed_port, post_json, send, Deployment, Key, Node, Scripted,
    ADMIN_TOKEN, WAIT,
};

/// The fixture's own `advanced.usage_flush_interval_ms`: the unit checkpoint flusher's tick.
const FLUSH_MS: u64 = 100;
/// What the node logs, every tick, for a money checkpoint that does not resolve.
const UNRESOLVED: &str = "remains unresolved";
/// The pool a served call names, over the keyless provider.
const SERVED: &str = "served";
/// The pool no upstream can take: its only provider is keyed, in clear, on a private host that is
/// not loopback.
const LOCKED: &str = "locked";

/// A keyed provider's base URL in clear on a private host that is not loopback (RFC 1918: plaintext
/// is a valid base URL for a private local-model upstream, BUSBAR-3132). The dial carrying its
/// credential is refused before any connection, the address judged not loopback (BUSBAR-3146), so
/// no member takes a call and nothing is ever sent.
fn unreachable_in_clear() -> String {
    format!("http://10.255.255.1:{}", closed_port())
}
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

/// One `pools.rate_card:` entry: the model priced per token (an unwritten write tier at the input
/// rate, as 1.5.5 billed it), every open class explicit 0.
fn rate_entry(model: &str) -> String {
    format!(
        "    {model}: {{ units: {{ input: {UTOK}, output: {UTOK}, cache_read: 0, \
         cache_write: {UTOK}, search_units: 0, classifications: 0, web_fetch_requests: 0, \
         unitemized_tokens: 0, \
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

/// The node's log as it stands, as a mark: what it writes after is judged by [`settles`].
fn mark(node: &Node) -> usize {
    node.log().len()
}

/// Two flush intervals after `class`'s answer, the node has logged no "remains unresolved" line
/// since `mark` (taken before the request): the unit's checkpoint was judged only once its one
/// audit line was sealed, and retired at its first judgement. A checkpoint judged before its line
/// exists is logged unresolved on every tick until the line comes.
fn settles(node: &Node, class: &str, mark: usize) {
    flush_intervals(2);
    let log = node.log();
    let since: Vec<&str> = log[mark..]
        .lines()
        .filter(|line| line.contains(UNRESOLVED))
        .collect();
    assert!(
        since.is_empty(),
        "{class}: a money checkpoint was left unresolved after the unit ended:\n{}\n\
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
        // Keyed, in clear, not loopback: its credential is never presented, so no member can take
        // a call. Anthropic's dialect states its own default credential style.
        .provider("shut", "anthropic", &unreachable_in_clear())
        .section(&format!(
            "pools:\n  models:\n    served-model:\n      provider: open\n    locked-model:\n      \
             provider: shut\n  \
             {SERVED}:\n    members:\n      - {{ model: served-model }}\n  \
             {LOCKED}:\n    members:\n      - {{ model: locked-model }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}{}  fees: {{ per_request: 0 }}\n",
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
    let at = mark(&node);
    let first = at;
    let served = post_json(
        node.data,
        "/v1/chat/completions",
        &served_key.token,
        &chat(SERVED),
    );
    assert_eq!(served.status, 200, "served: {}", served.text());
    settles(&node, "served", at);
    sealed(&node, &served_key, 1, "served");
    let records = node.records_of(&served_key);
    assert_eq!(
        records.len(),
        1,
        "served: one unit, one record: {records:?}"
    );

    // REFUSED (403): the key's grant names nothing the request reaches. A unit it opened seals
    // one refused record with zero usage; it never seals more.
    let at = mark(&node);
    let refused = post_json(
        node.data,
        "/v1/chat/completions",
        &refused_key.token,
        &chat(SERVED),
    );
    assert_eq!(refused.status, 403, "refused: {}", refused.text());
    settles(&node, "refused (403)", at);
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
    let at = mark(&node);
    let authorization = bearer(&catalog_key.token);
    let catalog = send(
        node.data,
        "GET",
        "/v1/models",
        &[("Authorization", authorization.as_str())],
        b"",
    );
    settles(&node, &format!("catalog ({})", catalog.status), at);
    let records = node.records_of(&catalog_key);
    assert!(
        records.len() <= 1,
        "catalog ({}): one unit seals one record at most: {records:?}",
        catalog.status
    );

    // NO UPSTREAM (503): admitted, then no member can take it. The unit ran and ended refused:
    // it seals its one record with zero usage before its checkpoint is judged.
    let at = mark(&node);
    let locked = post_json(
        node.data,
        "/v1/chat/completions",
        &locked_key.token,
        &chat(LOCKED),
    );
    assert_eq!(locked.status, 503, "no upstream: {}", locked.text());
    settles(&node, "no upstream (503)", at);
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
    // And from the first answer on, nothing was ever left unresolved.
    settles(&node, "the run", first);
}

/// The inbound table's node shape (one keyed Anthropic provider, the model `test-model`, the pool
/// `pool-a`, no rate card) with its provider where no upstream can take a call: in clear on a host
/// that is not loopback, so its credential is never presented (the table's own loopback provider
/// is now dialled under its plaintext acceptance and answers). Its rows on the named pool path
/// (V75) and the catch-all (V77) are each admitted and answered 503; each unit seals its one record
/// and its checkpoint is never left unresolved. (The ad-hoc path, V76, ends its unit on the same
/// path.)
#[test]
fn e2e_checkpoint_settles_the_inbound_tables_no_upstream_rows() {
    let node = Deployment::new("checkpoint-settles-table")
        .provider("mock", "anthropic", &unreachable_in_clear())
        .section(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             pool-a:\n    members:\n      - { model: test-model }\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback test upstream\" }\n",
        )
        .boot();
    let key = mint(&node, r#"{"name":"table-good","allowed_pools":["pool-a"]}"#);
    let anthropic =
        br#"{"model":"test-model","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#;
    let openai = br#"{"model":"pool-a","messages":[{"role":"user","content":"hi"}]}"#;
    for (sealed_so_far, (row, path, body)) in [
        ("V75", "/pool-a/v1/messages", &anthropic[..]),
        ("V77", "/v1/chat/completions", &openai[..]),
    ]
    .into_iter()
    .enumerate()
    {
        let at = mark(&node);
        let answered = post_json(node.data, path, &key.token, body);
        assert_eq!(answered.status, 503, "{row} {path}: {}", answered.text());
        let class = format!("{row} {path} (503)");
        settles(&node, &class, at);
        sealed(&node, &key, sealed_so_far + 1, &class);
        let records = node.records_of(&key);
        assert!(
            records
                .iter()
                .all(|record| record["usage"]["fee_count"] == 0),
            "{class}: nothing billed: {records:?}"
        );
    }
}
