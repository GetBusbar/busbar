// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY, through the real binary: the billable units a rate card must price are the ones the
//! admitted native plane images DECLARED at describe (ARCH-DECISIONS 2: core asks the plane what
//! it bills), never a built-in table.
//!
//! - A 1.5.5 deployment whose root `rate_card:` priced tokens only boots migrated: the first boot
//!   plans the open units of the plane its unqualified lanes belong to (the cache-write TTL units
//!   at the rate 1.5.5 billed the write at on the lane's protocol, the rest at 0), so a partitioned
//!   Chat cache write bills what 1.5.5 billed after the upgrade, never left unpriced. On `openai`
//!   (Chat) 1.5.5 billed a cache write inside the input, so the write and its TTL units take the
//!   lane's `input_utok` and a stated `cache_write_utok` is not applied (docs/migration-1.6.md,
//!   "Usage and rate cards").
//! - A current card may omit declared classes. Chat still succeeds, but a complete usage total
//!   requires a price for every counted class. Explicit zero rates make the TTL writes free.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::path::{Path, PathBuf};

use busbar_plugin_sdk::yaml::prelude::{MappingExt as _, Value, ValueExt as _};

/// The card's per-token prices, in micro-units.
const INPUT_UTOK: i64 = 3;
const OUTPUT_UTOK: i64 = 15;
const CACHE_READ_UTOK: i64 = 1;
const CACHE_WRITE_UTOK: i64 = 5;

/// What the scripted Chat upstream reports for every call: 100 prompt tokens of which 30 were
/// read from the cache and 20 written to it, the write partitioned 8 (30 minutes) and 12 (12
/// hours), and 9 completion tokens.
const PROMPT: i64 = 100;
const CACHED: i64 = 30;
const WRITTEN: i64 = 20;
const TTL_30M: i64 = 8;
const TTL_12H: i64 = 12;
const COMPLETION: i64 = 9;

fn workdir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-native-units-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// The Chat usage the upstream answers with: a cache write partitioned by TTL.
fn partitioned_usage() -> busbar_plugin_sdk::json::Value {
    busbar_plugin_sdk::json::json!({
        "prompt_tokens": PROMPT, "completion_tokens": COMPLETION,
        "total_tokens": PROMPT + COMPLETION,
        "prompt_tokens_details": {
            "cached_tokens": CACHED, "cache_write_tokens": WRITTEN,
            "cache_write_tokens_details": {"ttl_30m_tokens": TTL_30M, "ttl_12h_tokens": TTL_12H}
        }
    })
}

/// Write `config` (with `{data}`, `{admin}` and `{signing}` filled in) and the catalog naming
/// `mock` as a keyless OpenAI Chat provider at a scripted upstream, then start the binary.
fn boot(dir: &Path, config: &str) -> common::chat_spend::Gateway {
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(dir);
    let path = dir.join("config.yaml");
    std::fs::write(
        &path,
        config
            .replace("{data}", &data.to_string())
            .replace("{admin}", &admin.to_string())
            .replace("{signing}", &signing.display().to_string()),
    )
    .expect("write config.yaml");
    let upstream = common::chat_spend::chat_upstream(
        busbar_plugin_sdk::json::parse_foreign(
            &busbar_plugin_sdk::json::to_vec(&partitioned_usage()).expect("the usage is JSON"),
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
    if !config.contains("config_version:") {
        let _ = common::boot::migrate(&path);
    }
    common::chat_spend::Gateway::spawn(dir, &path, &providers, data, admin, &[])
}

/// The 1.5.5 operator login: the token by reference (the first boot replaces it with its digest).
const OPERATOR_1_5_5: &str = "identity-providers:
  admin-tokens:
    module: admin-tokens
    token: { env: BUSBAR_ADMIN_TOKEN }
";

/// The current operator login: the digest of the token the gateway is started with.
fn operator_current() -> String {
    let digest = hex::encode(busbar_crypto::sha256(common::chat_spend::ADMIN_TOKEN.as_bytes()));
    format!(
        "identity-providers:\n  admin-tokens:\n    module: admin-tokens\n    settings: {{ sha256: \
         \"{digest}\" }}\n"
    )
}

/// What every deployment here shares (beside its operator login and its llm settings): loopback
/// listeners accepted in the clear, a `keys` chain and the one keyless provider.
const SHARED: &str = "listen: \"127.0.0.1:{data}\"
admin_listen: \"127.0.0.1:{admin}\"
listen_insecure_transport: { accept: [plaintext], reason: \"loopback test node\" }
admin_listen_insecure_transport: { accept: [plaintext], reason: \"loopback test node\" }
admin_require_mtls: false
store: { module: memory }
auth:
  chain: [keys]
  signing_key: { file: \"{signing}\" }
  admin_auth: [admin-tokens]
providers:
  mock:
    api_key: none
    allow_private: true
";

/// A 1.5.5 document's llm settings: the model at the root and no flat fee. (1.5.5 dialled the
/// plaintext loopback upstream with no setting; the upgrade writes the plane's acceptance.)
const LLM_1_5_5: &str = "models:
  test-model:
    provider: mock
per_request_fee: 0
";

/// A current document's llm settings, the llm plane's `pools:` block less its card: the model, the
/// plaintext loopback upstream accepted on the plane that serves it, and no flat fee.
const LLM_CURRENT: &str = "pools:
  models:
    test-model:
      provider: mock
  insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }
  fees: { per_request: 0 }
";

#[test]
fn e2e_native_units_priced_a_1_5_5_card_boots_migrated_and_bills_the_ttl_write_at_its_rate() {
    let dir = workdir("ttl-migrated");
    // A 1.5.5 document (no `config_version`): the card prices the four token tiers only, as every
    // 1.5.5 card did; 1.5.5 billed every other unit at nothing.
    let config = format!(
        "{OPERATOR_1_5_5}{SHARED}{LLM_1_5_5}rate_card:\n  test-model: {{ input_utok: {INPUT_UTOK}, \
         output_utok: {OUTPUT_UTOK}, cache_read_utok: {CACHE_READ_UTOK}, cache_write_utok: \
         {CACHE_WRITE_UTOK} }}\n"
    );
    let mut gateway = boot(&dir, &config);
    // Any failure past the boot shows the node's log (the first boot upgrades and re-executes).
    let log = gateway.log.clone();
    let _dump = common::boot::DumpOnPanic(&log);
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("the 1.5.5 card boots migrated; log:\n{log}"));

    let migrated = std::fs::read_to_string(dir.join("config.yaml")).expect("config.yaml");
    let doc: Value = busbar_plugin_sdk::yaml::from_str(&migrated).expect("the migrated YAML");
    assert!(
        doc.get("config_version").is_some(),
        "the first boot stamped the migrated document:\n{migrated}"
    );
    // The upgrade moved the 1.5.5 root card into the llm plane's `pools:` block.
    let units = doc.at("pools").at("rate_card").at("test-model").at("units");
    for unit in ["cache_write_30m", "cache_write_12h"] {
        assert!(
            units.as_mapping().is_some_and(|units| units.contains_key(unit)),
            "the first boot planned the declared TTL write unit `{unit}` onto the entry:\n{migrated}"
        );
    }

    // Input is the prompt less the cache read and the cache write; the partitioned write is
    // billed by TTL at the input rate: 1.5.5 billed Chat cache writes inside the input (never at 0
    // and never at the stated `cache_write_utok`), and the upgrade keeps that bill
    // (docs/migration-1.6.md, "Usage and rate cards").
    let input = PROMPT - CACHED - WRITTEN;
    let want = input * INPUT_UTOK
        + CACHED * CACHE_READ_UTOK
        + (TTL_30M + TTL_12H) * INPUT_UTOK
        + COMPLETION * OUTPUT_UTOK;
    assert_eq!(want, 375, "the fixture's own arithmetic");
    assert_eq!(
        gateway.one_chat_spend_micros().expect("migrated prices"),
        want,
        "the partitioned cache write is priced at the rate 1.5.5 billed it at; log:\n{}",
        gateway.log()
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}

fn current_card_spend(tag: &str, ttl_rates: &str) -> Result<i64, busbar_plugin_sdk::json::Value> {
    let dir = workdir(tag);
    let config = format!(
        "config_version: 1\n{operator}{SHARED}{LLM_CURRENT}  rate_card:\n    test-model: {{ units: \
         {{ input: {INPUT_UTOK}, output: {OUTPUT_UTOK}, cache_read: 0, \
         cache_write: {INPUT_UTOK}{ttl_rates} }} }}\n",
        operator = operator_current()
    );
    let mut gateway = boot(&dir, &config);
    let log = gateway.log.clone();
    let _dump = common::boot::DumpOnPanic(&log);
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("the current card boots; log:\n{log}"));
    let spend = gateway.one_chat_spend_micros();
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
    spend
}

#[test]
fn omitted_ttl_rates_allow_chat_but_usage_refuses_an_incomplete_total() {
    let conflict = current_card_spend("silent-class", "").expect_err("usage must return 409");
    assert_eq!(conflict["code"].as_str(), Some("BUSBAR-8111"));
    let error = &conflict["error"];
    assert_eq!(error["code"].as_str(), Some("unpriced_class"));
    assert_eq!(error["reason"].as_str(), Some("unpriced"));
    // Either partition may be the first unpriced counter the ledger visits.
    let message = error["message"].as_str().expect("conflict message");
    assert!(
        message.contains("cache_write_30m") || message.contains("cache_write_12h"),
        "{message}"
    );
}

#[test]
fn explicit_zero_ttl_rates_bill_only_uncached_input_and_output() {
    let spend = current_card_spend("free-ttl", ", cache_write_30m: 0, cache_write_12h: 0")
        .expect("explicit zero rates give a complete total");
    let want = (PROMPT - CACHED - WRITTEN) * INPUT_UTOK + COMPLETION * OUTPUT_UTOK;
    assert_eq!(want, 285, "the fixture's own arithmetic");
    assert_eq!(spend, want);
}
