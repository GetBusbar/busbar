// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY, INTERFACE-MOVE row 10 (RULING, standing reviewer lane 1A money, 24 Nov 20:5x,
//! ROW10-PRICE-OPTIONAL-UNREAD, item 2): a present rate card that names a lane and leaves a
//! price-REQUIRED class of the linked llm plane unpriced (every class it declares is required) is
//! refused by name and code (BUSBAR-3118) at `--validate`, at boot (nothing binds) and at reload (the
//! running generation keeps serving at its own prices). The control: the same card, complete,
//! boots and prices.
//!
//! Every fact here crossed a socket or a process boundary: the real binary on a written deployment
//! and a scripted provider on loopback.

#![cfg(unix)]

mod common;
mod e2e_support;

use std::time::{Duration, Instant};

use busbar_contract::json::{self, JsonValueTrait as _, Value};
use e2e_support::{chat_answer, post_json, send, Deployment, Node, Scripted, WAIT};

/// The priced model: the lane the card names.
const MODEL: &str = "row10-priced-model";
/// The provider, keyless on a loopback stand-in upstream.
const PROVIDER: &str = "row10-upstream";
/// The card's per-token prices, in micro-units per token.
const INPUT_UTOK: u128 = 2000;
const OUTPUT_UTOK: u128 = 8000;
/// What the stand-in upstream reports for every call.
const PROMPT_TOKENS: u64 = 7;
const COMPLETION_TOKENS: u64 = 3;
/// The class the incomplete card leaves unpriced: one the linked llm plane declares (required).
const LEFT_OUT: &str = "images";

/// The lane's `units`, complete (`common::llm_card`).
fn complete_units() -> String {
    common::llm_card::units(INPUT_UTOK, OUTPUT_UTOK)
}

/// The lane's `units` with [`LEFT_OUT`] unpriced.
fn incomplete_units() -> String {
    let complete = complete_units();
    let incomplete = complete.replace(&format!(", {LEFT_OUT}: 0"), "");
    assert_ne!(
        incomplete, complete,
        "the fixture prices {LEFT_OUT} at 0 in the complete card"
    );
    incomplete
}

/// The `pools:` block over [`MODEL`], its card's one lane priced by `units`.
fn pools(units: &str) -> String {
    format!(
        "pools:\n  models:\n    {MODEL}:\n      provider: {PROVIDER}\n  \
         row10-pool:\n    members:\n      - {{ model: {MODEL} }}\n  \
         insecure_transport: {{ accept: plaintext, reason: \"loopback stand-in upstream\" }}\n  \
         rate_card:\n    {MODEL}: {{ units: {units} }}\n  fees: {{ per_request: 0 }}\n"
    )
}

fn deployment(tag: &str, upstream: &Scripted, units: &str) -> Deployment {
    Deployment::new(tag)
        .keyless_provider(PROVIDER, "openai", &upstream.url(""))
        .section(&pools(units))
}

/// The refusal names the lane, the class and the code, with the fix.
fn assert_names_the_unpriced_class(out: &str, phase: &str) {
    assert!(out.contains("BUSBAR-3118"), "{phase}: by code: {out}");
    assert!(
        out.contains(&format!(
            "pools.rate_card['{MODEL}'] leaves price-required class(es) {LEFT_OUT} unpriced"
        )),
        "{phase}: by name, the lane and the class: {out}"
    );
    assert!(
        out.contains("0 explicitly makes it free"),
        "{phase}: the fix: {out}"
    );
}

#[test]
fn a_required_class_left_unpriced_is_refused_at_validate_and_at_boot() {
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));

    let (passed, out) = deployment("row10-validate-ok", &upstream, &complete_units()).validate();
    assert!(passed, "the control: the complete card validates: {out}");

    let (passed, out) = deployment("row10-validate", &upstream, &incomplete_units()).validate();
    assert!(!passed, "--validate refuses the card: {out}");
    assert_names_the_unpriced_class(&out, "--validate");

    let (status, out) = deployment("row10-boot", &upstream, &incomplete_units()).refused();
    assert!(!status.success(), "boot refuses the card: {out}");
    assert_names_the_unpriced_class(&out, "boot");
}

/// One served chat call through the pool: it must answer 200.
fn served_call(node: &Node, token: &str, phase: &str) {
    let chat = br#"{"model":"row10-pool","messages":[{"role":"user","content":"ping"}]}"#;
    let reply = post_json(node.data, "/v1/chat/completions", token, chat);
    assert_eq!(reply.status, 200, "{phase}: served: {}", reply.text());
}

/// Wait until the usage read files `calls` requests, then hold the spend to the running card's
/// exact price (a refused read, 409 unpriced, is the fault).
fn assert_spend(node: &Node, calls: u128, phase: &str) {
    let per_call =
        u128::from(PROMPT_TOKENS) * INPUT_UTOK + u128::from(COMPLETION_TOKENS) * OUTPUT_UTOK;
    let exact = |value: &Value| {
        value
            .as_u64()
            .map(u128::from)
            .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
    };
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(reply.status, 200, "{phase}: usage read: {}", reply.text());
        let usage = json::parse_value(&reply.body).expect("the usage read is JSON");
        if exact(&usage["total"]["requests"]) == Some(calls) {
            assert_eq!(
                exact(&usage["total"]["spend_micros"]),
                Some(per_call * calls),
                "{phase}: priced by the running card: {usage}"
            );
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{phase}: never filed {calls} requests: {usage}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_reload_to_a_card_leaving_a_required_class_unpriced_is_refused_and_the_running_card_serves() {
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = deployment("row10-reload", &upstream, &complete_units()).boot();
    let key = node.mint(&json::json!({ "name": "row10-reload", "allowed_pools": ["*"] }));
    served_call(&node, &key.token, "boot");
    assert_spend(&node, 1, "boot");

    // The operator's file now leaves the required class unpriced.
    let config = node.config_path();
    let written = std::fs::read_to_string(&config).expect("the node's config.yaml reads");
    let complete = complete_units();
    assert!(
        written.contains(&complete),
        "the booted file carries the complete lane"
    );
    std::fs::write(&config, written.replace(&complete, &incomplete_units()))
        .expect("rewrite config.yaml");

    let reply = node.operator("POST", "/api/v1/admin/config/reload", None);
    assert!(
        reply.status >= 400,
        "the reload is refused: {} {}",
        reply.status,
        reply.text()
    );
    // The refusal reaches the operator: in the answer, else in the node's log.
    assert_names_the_unpriced_class(&format!("{}\n{}", reply.text(), node.log()), "reload");

    // The old generation keeps serving, at its own prices.
    served_call(&node, &key.token, "after the refused reload");
    assert_spend(&node, 2, "after the refused reload");
    let health = send(node.data, "GET", "/healthz", &[], b"");
    assert_eq!(health.status, 200, "healthy: {}", health.text());
}
