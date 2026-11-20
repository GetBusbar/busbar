// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UD-34 (owner): the 1.5.5 opt-in `x-busbar-route-policy` / `x-busbar-route-target` transparency
//! headers, through the real binary.
//!
//! - Off by default: a served call carries neither header.
//! - With `telemetry.response_headers.route_policy: true`, a served call carries both: the policy
//!   header is the id of the route that served it, the target header is the name of the member core
//!   routed to as the operator wrote it. Neither value is a URL, an address with a port, or any byte
//!   of the provider credential the deployment holds.
//! - A request refused before routing (a key not granted the model: 403) carries neither.
//! - A 1.5.5 deployment that turned the headers on (`advanced.response_headers.route_policy: true`)
//!   boots migrated with the setting kept, and its served calls carry both headers.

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

use std::path::{Path, PathBuf};

use busbar_contract::yaml::prelude::{MappingExt as _, Value as Yaml, ValueExt as _};
use e2e_support::{chat_answer, post_json, Deployment, Key, Node, Reply, Scripted};
use serde_json::json;

const POLICY: &str = "x-busbar-route-policy";
const TARGET: &str = "x-busbar-route-target";

/// The model the routed pool serves, and the model only the other pool serves.
const MODEL: &str = "route-hdr-model";
const OTHER_MODEL: &str = "route-hdr-other-model";
const POOL: &str = "route-hdr-pool";
const OTHER_POOL: &str = "route-hdr-other-pool";

/// The provider credential the deployment holds. Its bytes are upper-case letters and `_` only,
/// none of which can appear in a route id (digits) or in the member names above (lower case and
/// `-`): a header that echoed any part of it is caught byte by byte.
const PROVIDER_KEY: &str = "SK_QZWXYV_JPQ_ACGBFINS";

/// One `rate_card:` entry: the model priced per token, every open class explicit 0, so a call is
/// never refused for want of a price.
fn rate_entry(model: &str) -> String {
    format!(
        "  {model}: {{ input_utok: 1, output_utok: 1, units: {{ \
         search_units: 0, classifications: 0, web_fetch_requests: 0, unitemized_tokens: 0, \
         images: 0, audio_ms: 0, guardrail_automated_reasoning_policies: 0, \
         guardrail_automated_reasoning_policy_units: 0, guardrail_content_policy_image_units: 0, \
         guardrail_content_policy_units: 0, guardrail_contextual_grounding_policy_units: 0, \
         guardrail_sensitive_information_policy_free_units: 0, \
         guardrail_sensitive_information_policy_units: 0, guardrail_topic_policy_units: 0, \
         guardrail_word_policy_units: 0 }} }}\n"
    )
}

/// A keys-chain node over two OpenAI providers at `upstream`, two pools each routing its own
/// model, an open key and a key granted only the other pool. The routed model's provider is
/// keyless (a credential is never presented over the loopback's plaintext); the other pool's
/// provider holds the planted credential (`MOCK_KEY`), so the deployment carries it. `headers` is
/// the `telemetry.response_headers` block as flow YAML, or `None` to state nothing (the default).
fn node(tag: &str, upstream: &Scripted, headers: Option<&str>) -> (Node, Key, Key) {
    let mut deployment = Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .provider("keyed", "openai", &upstream.url(""))
        .env("MOCK_KEY", PROVIDER_KEY)
        .section(&format!(
            "models:\n  {MODEL}:\n    provider: mock\n  {OTHER_MODEL}:\n    provider: keyed\n"
        ))
        .section(&format!(
            "pools:\n  {POOL}:\n    members:\n      - {{ model: {MODEL} }}\n  \
             {OTHER_POOL}:\n    members:\n      - {{ model: {OTHER_MODEL} }}\n"
        ))
        .section(
            "llm:\n  insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n",
        )
        .section(&format!(
            "rate_card:\n{}{}per_request_fee: 0\n",
            rate_entry(MODEL),
            rate_entry(OTHER_MODEL)
        ));
    if let Some(headers) = headers {
        deployment = deployment.section(&format!("telemetry:\n  response_headers: {headers}\n"));
    }
    let node = deployment.boot();
    // The mint spec is parsed into whichever JSON value the support module's `mint` takes.
    let open = node.mint(&r#"{"name":"route-hdr-open"}"#.parse().expect("the open key's spec"));
    let scoped = node.mint(
        &format!(r#"{{"name":"route-hdr-scoped","allowed_pools":["{OTHER_POOL}"]}}"#)
            .parse()
            .expect("the scoped key's spec"),
    );
    (node, open, scoped)
}

fn chat(model: &str) -> Vec<u8> {
    json!({ "model": model, "messages": [{ "role": "user", "content": "ping" }] })
        .to_string()
        .into_bytes()
}

/// Neither header is on `reply`.
fn carries_neither(reply: &Reply, what: &str) {
    for name in [POLICY, TARGET] {
        assert!(
            reply.header(name).is_none(),
            "{what} carries no {name}: {:?}",
            reply.headers
        );
    }
}

/// A route-header value names no URL, no address with a port and no byte of the credential.
fn names_nothing_secret(name: &str, value: &str) {
    assert!(!value.is_empty(), "{name} is not empty");
    assert!(!value.contains("://"), "{name} is no URL: {value}");
    assert!(
        !value
            .as_bytes()
            .windows(2)
            .any(|pair| pair[0] == b':' && pair[1].is_ascii_digit()),
        "{name} names no port: {value}"
    );
    for byte in PROVIDER_KEY.bytes() {
        assert!(
            !value.as_bytes().contains(&byte),
            "{name} carries no byte of the provider credential ({:?} in {value})",
            byte as char
        );
    }
}

/// Both headers are on a served `reply`, the target naming `member`.
fn carries_both(reply: &Reply, member: &str) {
    let policy = reply
        .header(POLICY)
        .unwrap_or_else(|| panic!("a served call carries {POLICY}: {:?}", reply.headers));
    let target = reply
        .header(TARGET)
        .unwrap_or_else(|| panic!("a served call carries {TARGET}: {:?}", reply.headers));
    names_nothing_secret(POLICY, policy);
    names_nothing_secret(TARGET, target);
    assert!(
        policy.bytes().all(|b| b.is_ascii_digit()),
        "{POLICY} is the id of the route that served the call: {policy}"
    );
    assert_eq!(
        target, member,
        "{TARGET} is the configured member core routed to"
    );
}

fn workdir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-route-headers-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// A 1.5.5 document (no `config_version`) that turned the route headers on, over one keyless
/// OpenAI provider at `upstream`, started through the first boot's migration.
fn boot_1_5_5(dir: &Path, upstream: &Scripted) -> common::chat_spend::Gateway {
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(dir);
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "listen: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\"\n\
             listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
             admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
             admin_require_mtls: false\nstore: {{ module: memory }}\n\
             identity-providers:\n  admin-tokens:\n    module: admin-tokens\n    \
             token: {{ env: BUSBAR_ADMIN_TOKEN }}\n\
             auth:\n  chain: [keys]\n  signing_key: {{ file: \"{signing}\" }}\n  \
             admin_auth: [admin-tokens]\n\
             providers:\n  mock:\n    api_key: none\n\
             models:\n  test-model:\n    provider: mock\n\
             llm:\n  insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n\
             per_request_fee: 0\n\
             rate_card:\n  test-model: {{ input_utok: 3.0, output_utok: 15.0 }}\n\
             advanced:\n  response_headers:\n    route_policy: true\n",
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");
    let providers = dir.join("providers.yaml");
    std::fs::write(
        &providers,
        format!(
            "mock:\n  protocol: openai\n  base_url: \"{}\"\n  error_map: {{}}\n",
            upstream.url("")
        ),
    )
    .expect("write providers.yaml");
    common::chat_spend::Gateway::spawn(dir, &config, &providers, data, admin, &[])
}

/// The proofs, named under the target so a run filtered by `e2e_route_headers` selects them.
mod e2e_route_headers {
    use super::*;

    #[test]
    fn off_by_default_a_served_call_carries_neither_route_header() {
        let upstream = Scripted::start(200, &chat_answer(3, 1));
        let (node, open, _) = node("route-hdr-default", &upstream, None);
        let served = post_json(node.data, "/v1/chat/completions", &open.token, &chat(MODEL));
        assert_eq!(served.status, 200, "the call is served: {}", served.text());
        carries_neither(&served, "a served call on the default configuration");
    }

    #[test]
    fn opted_in_a_served_call_names_its_route_and_member_and_a_403_names_neither() {
        let upstream = Scripted::start(200, &chat_answer(3, 1));
        let (node, open, scoped) = node("route-hdr-on", &upstream, Some("{ route_policy: true }"));

        let served = post_json(node.data, "/v1/chat/completions", &open.token, &chat(MODEL));
        assert_eq!(served.status, 200, "the call is served: {}", served.text());
        carries_both(&served, MODEL);

        let posts = upstream.posts("chat/completions");
        let refused = post_json(
            node.data,
            "/v1/chat/completions",
            &scoped.token,
            &chat(MODEL),
        );
        assert_eq!(
            refused.status,
            403,
            "a key not granted the model is refused: {}",
            refused.text()
        );
        assert_eq!(
            upstream.posts("chat/completions"),
            posts,
            "the refused call reached no member"
        );
        carries_neither(&refused, "a 403 refused before routing");
    }

    #[test]
    fn a_1_5_5_deployment_that_turned_them_on_boots_migrated_with_the_setting_kept() {
        let upstream = Scripted::start(200, &chat_answer(3, 1));
        let dir = workdir("migrated");
        let mut gateway = boot_1_5_5(&dir, &upstream);
        gateway
            .ready()
            .unwrap_or_else(|log| panic!("the 1.5.5 deployment boots migrated; log:\n{log}"));

        let migrated = std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml");
        let doc: Yaml = busbar_contract::yaml::from_str(&migrated).expect("the migrated YAML");
        assert!(
            doc.get("config_version").is_some(),
            "the first boot stamped the migrated document:\n{migrated}"
        );
        let kept = ["advanced", "telemetry"].into_iter().any(|section| {
            doc.at(section)
                .at("response_headers")
                .at("route_policy")
                .as_bool()
                == Some(true)
        });
        assert!(
            kept,
            "the upgrade carries route_policy: true, never drops it:\n{migrated}"
        );

        let (status, minted) = gateway.admin(
            "POST",
            "/api/v1/admin/keys",
            Some(r#"{"name":"route-hdr-migrated"}"#),
        );
        assert!(status < 300, "mint a key: {status} {minted}");
        let token = minted
            .split("\"token\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| panic!("the admin API mints a key: {minted}"));
        let served = post_json(
            gateway.data,
            "/v1/chat/completions",
            token,
            &chat("test-model"),
        );
        assert_eq!(
            served.status,
            200,
            "the migrated deployment serves: {}\nlog:\n{}",
            served.text(),
            gateway.log()
        );
        carries_both(&served, "test-model");
    }
}
