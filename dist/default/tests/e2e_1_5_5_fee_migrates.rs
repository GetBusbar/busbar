// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY across the upgrade, through the real binary: a 1.5.5 document (no `config_version`) with
//! root `models:`, `pools:`, a token-only `rate_card:` and a non-zero `per_request_fee:` boots
//! through the first boot's upgrade, and one priced request is charged EXACTLY its token classes
//! at the card's rates plus the flat fee, read back from the admin usage view. The upgraded
//! document carries the fee at `pools.fees.per_request` with the same figure, and no lane of the
//! moved card holds a `per_request` rate that could price the fee's own class over it.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::yaml::prelude::{MappingExt as _, Value, ValueExt as _};

/// The card's per-token prices, in micro-units.
const INPUT_UTOK: i64 = 2000;
const OUTPUT_UTOK: i64 = 8000;
/// The flat per-request fee, in minor units (hundredths of the cost unit).
const FEE_MINOR: i64 = 7;
/// Micro-units per minor unit.
const MICROS_PER_MINOR: i64 = 10_000;
/// What the scripted Chat upstream reports for every call.
const PROMPT: i64 = 7;
const COMPLETION: i64 = 3;

fn workdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-1-5-5-fee-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// The 1.5.5 document: the operator token by reference, one keyless provider and its model at the
/// root, a pool over it, a card pricing tokens only, and the flat fee.
fn config_1_5_5(data: u16, admin: u16, signing: &str) -> String {
    format!(
        "listen: \"127.0.0.1:{data}\"
admin_listen: \"127.0.0.1:{admin}\"
listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_require_mtls: false
store: {{ module: memory }}
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
auth:
  chain: [keys]
  signing_key: {{ file: \"{signing}\" }}
  admin_auth: [admin-tokens]
providers:
  mock:
    api_key: none
models:
  test-model:
    provider: mock
pools:
  priced:
    members:
      - {{ model: test-model }}
rate_card:
  test-model: {{ input_utok: {INPUT_UTOK}, output_utok: {OUTPUT_UTOK} }}
per_request_fee: {FEE_MINOR}
"
    )
}

/// The admin usage view's total.
fn usage_total(gateway: &common::chat_spend::Gateway) -> json::Value {
    let (status, body) = gateway.admin("GET", "/api/v1/admin/usage", None);
    assert_eq!(status, 200, "admin usage: {body}");
    json::parse_value(body.as_bytes()).expect("admin usage is JSON")["total"].clone()
}

#[test]
fn a_1_5_5_fee_boots_migrated_and_one_request_is_charged_its_tokens_plus_the_fee_exactly() {
    let want = PROMPT * INPUT_UTOK + COMPLETION * OUTPUT_UTOK + FEE_MINOR * MICROS_PER_MINOR;
    assert_eq!(want, 108_000, "the fixture's own arithmetic");

    let dir = workdir();
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        config_1_5_5(data, admin, &signing.display().to_string()),
    )
    .expect("write config.yaml");
    let upstream = common::chat_spend::chat_upstream(
        json::parse_foreign(
            &json::to_vec(&json::json!({
                "prompt_tokens": PROMPT, "completion_tokens": COMPLETION,
                "total_tokens": PROMPT + COMPLETION
            }))
            .expect("the usage is JSON"),
        )
        .expect("the usage reads as the upstream's"),
    );
    let providers = dir.join("providers.yaml");
    // `error_map` is required on a written catalog entry (the plane's provider schema).
    std::fs::write(
        &providers,
        format!(
            "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:{upstream}\"\n  \
             error_map: {{}}\n"
        ),
    )
    .expect("write providers.yaml");
    let _ = common::boot::migrate(&config);
    let mut gateway =
        common::chat_spend::Gateway::spawn(&dir, &config, &providers, data, admin, &[]);
    // Any failure past the boot shows the node's log (the first boot upgrades and re-executes).
    let log = gateway.log.clone();
    let _dump = common::boot::DumpOnPanic(&log);
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("the 1.5.5 document boots migrated; log:\n{log}"));

    // One priced request through a key granted every pool.
    let before = usage_total(&gateway);
    let (status, minted) = gateway.admin(
        "POST",
        "/api/v1/admin/keys",
        Some(r#"{"name":"fee","allowed_pools":["*"]}"#),
    );
    assert!(status < 300, "mint a key: {status} {minted}");
    let token = json::parse_value(minted.as_bytes()).expect("the minted key is JSON")["token"]
        .as_str()
        .unwrap_or_else(|| panic!("the admin API mints a key: {minted}"))
        .to_owned();
    let (status, answer) = common::chat_spend::http(
        data,
        "POST",
        "/v1/chat/completions",
        Some(&token),
        Some(r#"{"model":"priced","messages":[{"role":"user","content":"hi"}]}"#),
    );
    assert_eq!(
        status,
        200,
        "the priced request: {answer}\nlog:\n{}",
        gateway.log()
    );
    let requests = before["requests"].as_u64().unwrap_or(0) + 1;
    let deadline = Instant::now() + Duration::from_secs(20);
    let spent = loop {
        let total = usage_total(&gateway);
        // The view counts the request before it prices it: wait for the priced figure too.
        let priced = total["spend_micros"].as_i64().unwrap_or(0)
            - before["spend_micros"].as_i64().unwrap_or(0);
        if total["requests"].as_u64() >= Some(requests) && priced != 0 {
            break priced;
        }
        assert!(
            Instant::now() < deadline,
            "the request was never priced: total {total}\nfull usage view: {}\nrate history: {}\nstamped document:\n{}\nlog:\n{}",
            gateway.admin("GET", "/api/v1/admin/usage", None).1,
            gateway.admin("GET", "/api/v1/admin/ledger/rate-history", None).1,
            std::fs::read_to_string(&config).unwrap_or_default(),
            gateway.log()
        );
        std::thread::sleep(Duration::from_millis(100));
    };

    // The upgraded document: stamped, the fee at `pools.fees.per_request`, and no lane of the
    // moved card pricing the fee's class.
    let migrated = std::fs::read_to_string(&config).expect("config.yaml");
    let doc: Value = busbar_contract::yaml::from_str(&migrated).expect("the migrated YAML");
    let fee = doc.at("pools").at("fees").at("per_request").as_i64();
    let lane_fee = doc
        .at("pools")
        .at("rate_card")
        .at("test-model")
        .at("units")
        .as_mapping()
        .and_then(|units| units.get_key("per_request").cloned());
    assert_eq!(
        (
            doc.get("config_version").is_some(),
            spent,
            fee,
            lane_fee,
            doc.get("per_request_fee").is_some()
        ),
        (true, want, Some(FEE_MINOR), None, false),
        "(stamped, charged micro-units, pools.fees.per_request, rate_card lane per_request, root \
         per_request_fee left): one request is charged its tokens plus the fee exactly, and the \
         fee moved whole; document:\n{migrated}\nlog:\n{}",
        gateway.log()
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}
