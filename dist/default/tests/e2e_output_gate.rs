// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OUTPUT-GATE on the real binary (pm/OUTPUT-GATE-DESIGN.md section 3, request/response): an output
//! gate (`kind: gate`, `phase: [output]`, granted `prompt: ro`, its `timeout_ms` stated) screens what
//! the model ANSWERED. The models plane states its output document from the IR (D_OUTPUT_CONTENT_TYPE,
//! OUTPUT with END under RQ_OUTPUT); core holds the answered attempt until the gate decides. A gate
//! that rejects is the caller's answer, rendered in the caller's own dialect for each of the six
//! (openai, anthropic, gemini, bedrock, cohere, responses), and nothing of the model's answer reaches
//! the caller. A gate that abstains releases the held answer unchanged, and a deployment with no
//! output gate answers byte for byte as one whose output gate abstains.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;
mod e2e_support;

use busbar_contract::json::{json, JsonValueTrait as _, Value};
use e2e_support::{
    abstain, post_json, reject, Deployment, Key, Node, Reply, Scripted, WEBREQUEST_HOOK_IMAGE,
};

/// The gate's refusal message (shown: `expose_message: true`).
const REFUSAL: &str = "the answer is withheld by the e2e output gate";
/// What the caller reads as the refusal's message: core's own text of a policy refusal with the gate's
/// shown message appended (IF §12.15: core appends the hook's MESSAGE to its own text, never replaces it).
const SHOWN: &str =
    "the request was refused by policy: the answer is withheld by the e2e output gate";
/// The status the gate asks for (design section 3: the gate's status, clamped 400..=499).
const STATUS: u16 = 403;
/// What the model answers: text no refusal could contain, so a leak of the answer is seen.
const ANSWER_TEXT: &str = "the e2e model's private answer";

/// The six caller dialects of the models plane: each one's name, request target and body. The pool
/// `e2e` is named where the dialect names its model (the body, or the path for gemini and bedrock).
const DIALECTS: [(&str, &str, &str); 6] = [
    (
        "openai",
        "/v1/chat/completions",
        r#"{"model":"e2e","messages":[{"role":"user","content":"hi"}]}"#,
    ),
    (
        "anthropic",
        "/v1/messages",
        r#"{"model":"e2e","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#,
    ),
    (
        "gemini",
        "/v1beta/models/e2e:generateContent",
        r#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#,
    ),
    (
        "bedrock",
        "/model/e2e/converse",
        r#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#,
    ),
    (
        "cohere",
        "/v2/chat",
        r#"{"model":"e2e","messages":[{"role":"user","content":"hi"}]}"#,
    ),
    (
        "responses",
        "/v1/responses",
        r#"{"model":"e2e","input":"hi"}"#,
    ),
];

/// The OpenAI chat completion the far end answers every request with.
fn model_answer() -> Value {
    json!({
        "id": "chatcmpl-e2e-output", "object": "chat.completion", "created": 1, "model": "test-model",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": ANSWER_TEXT},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}
    })
}

/// The output gate `gate`, decided by the far end at `target`: screens the answer only
/// (`phase: [output]`), reads it (`prompt: ro`), states its deadline, and fails closed.
fn output_gate_hook(target: &Scripted) -> String {
    format!(
        "hooks:\n  gate:\n    module: webrequest\n    kind: gate\n    phase: [output]\n    \
         prompt: ro\n    timeout_ms: 2000\n    on_error: reject\n    expose_message: true\n    \
         settings: {{ url: \"{}\" }}\n    \
         insecure_transport: {{ accept: plaintext, reason: \"loopback test gate\" }}\n",
        target.url("/decide")
    )
}

/// One OpenAI provider at `upstream`, the model `test-model`, the pool `e2e` over it, and (with
/// `gate`) the output gate on the pool.
fn deployment(tag: &str, upstream: &Scripted, gate: Option<&Scripted>) -> Node {
    let deployment = Deployment::new(tag).keyless_provider("mock", "openai", &upstream.url(""));
    let models = "pools:\n  models:\n    test-model:\n      provider: mock\n  \
         insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n";
    let pool = "  e2e:\n    members:\n      - { model: test-model }\n";
    match gate {
        None => deployment.section(&format!("{models}{pool}")),
        Some(gate) => deployment
            .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
            .section(&output_gate_hook(gate))
            .section(&format!("{models}  hooks: [gate]\n{pool}")),
    }
    .boot()
}

fn key(node: &Node, name: &str) -> Key {
    // Granted the pool it calls: a key naming no pool reaches none (1.6 one-grant rule).
    node.mint(&json!({ "name": name, "allowed_pools": ["e2e"] }))
}

/// The refusal message where `dialect` writes it, and the dialect's own marks of an error answer.
fn refusal_in_dialect(dialect: &str, reply: &Reply) -> Result<(), String> {
    let body: Value = busbar_contract::json::parse_value(&reply.body)
        .map_err(|_| "the refusal is not a JSON document".to_owned())?;
    let message = match dialect {
        "openai" | "responses" => body["error"]["message"].as_str(),
        "anthropic" => {
            if body["type"] != "error" {
                return Err("not an Anthropic error (type: error)".to_owned());
            }
            body["error"]["message"].as_str()
        }
        "gemini" => {
            if body["error"]["code"] != u64::from(STATUS) {
                return Err("not a Gemini error carrying its status as error.code".to_owned());
            }
            body["error"]["message"].as_str()
        }
        "bedrock" => {
            if reply.header("x-amzn-errortype").is_none() {
                return Err("not a Bedrock error (no x-amzn-errortype)".to_owned());
            }
            body["message"].as_str()
        }
        "cohere" => body["message"].as_str(),
        other => return Err(format!("no dialect {other}")),
    };
    if message == Some(SHOWN) {
        Ok(())
    } else {
        Err(format!(
            "the gate's message is not the dialect's message: {message:?}"
        ))
    }
}

#[test]
fn a_rejecting_output_gate_refuses_a_whole_completion_in_each_callers_dialect() {
    let upstream = Scripted::start(200, &model_answer());
    // A gate that rejects every call it is asked: the request stage does not ask it (its only
    // phase is `output`), so every request is answered by the model and then screened.
    let gate = Scripted::start(200, &reject(STATUS, REFUSAL));
    let node = deployment("output-gate-reject", &upstream, Some(&gate));
    let key = key(&node, "e2e-output-gate-reject");

    let mut wrong = Vec::new();
    for (served, (dialect, path, body)) in DIALECTS.iter().enumerate() {
        let reply = post_json(node.data, path, &key.token, body.as_bytes());
        let text = reply.text();
        if reply.status != STATUS {
            wrong.push(format!(
                "{dialect}: status {} (want the gate's {STATUS}): {text}",
                reply.status
            ));
        } else if let Err(why) = refusal_in_dialect(dialect, &reply) {
            wrong.push(format!("{dialect}: {why}: {text}"));
        }
        if text.contains(ANSWER_TEXT) {
            wrong.push(format!(
                "{dialect}: the withheld answer reached the caller: {text}"
            ));
        }
        // The answer was asked for (the output gate screens what was answered) ...
        assert_eq!(
            upstream.posts("chat/completions"),
            served + 1,
            "{dialect}: the provider answers every request once"
        );
    }
    // ... and the gate decided on it.
    assert!(
        gate.posts("/decide") >= DIALECTS.len(),
        "the output gate was asked once per answer: {} asks",
        gate.posts("/decide")
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_abstaining_output_gate_releases_the_answer_as_a_node_without_one_answers() {
    let upstream = Scripted::start(200, &model_answer());
    let gate = Scripted::start(200, &abstain());
    let screened = deployment("output-gate-abstain", &upstream, Some(&gate));
    let plain = deployment("output-gate-none", &upstream, None);
    let screened_key = key(&screened, "e2e-output-gate-abstain");
    let plain_key = key(&plain, "e2e-output-gate-none");

    let mut wrong = Vec::new();
    for (dialect, path, body) in DIALECTS {
        let released = post_json(screened.data, path, &screened_key.token, body.as_bytes());
        let unscreened = post_json(plain.data, path, &plain_key.token, body.as_bytes());
        for (which, reply) in [("abstaining gate", &released), ("no gate", &unscreened)] {
            if reply.status != 200 || !reply.text().contains(ANSWER_TEXT) {
                wrong.push(format!(
                    "{dialect} ({which}): not served the model's answer: {} {}",
                    reply.status,
                    reply.text()
                ));
            }
        }
        // Same dialect as the provider: nothing is minted, so the two answers are the same bytes.
        if dialect == "openai" && released.body != unscreened.body {
            wrong.push(format!(
                "openai: a released answer differs from an unscreened one:\n{}\n{}",
                released.text(),
                unscreened.text()
            ));
        }
    }
    assert!(
        gate.posts("/decide") >= DIALECTS.len(),
        "the output gate was asked once per answer: {} asks",
        gate.posts("/decide")
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
