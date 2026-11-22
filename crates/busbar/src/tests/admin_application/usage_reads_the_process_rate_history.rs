// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use busbar_contract::json::{self, JsonValueTrait};
use busbar_contract::records::MeteringDelta;
use busbar_kernel::governance::METERING_BUCKET_SECS;

use crate::root::test_plugins as plugins;

const LANE: &str = "m-dated-read";
const PROVIDER: &str = "dated-read";
const TOKENS: u64 = 1_000;

/// The LLM plane's instance name: its card and fees are keyed by it and its lanes qualified by it.
pub(super) const LLM: &str = "llm";

/// The LLM plane's lane for `model`, as the composed card and the usage rows key a priced llm unit:
/// the instance name, the plane-lane separator, the model.
pub(super) fn llm_lane(model: &str) -> String {
    format!("{LLM}{}{model}", busbar_kernel::governance::PLANE_LANE_SEP)
}

/// The 1.5.5 per-token fields of a card entry and the usage class each one prices in a plane card.
const TOKEN_RATE_CLASSES: [(&str, &str); 4] = [
    ("input_utok", "input"),
    ("output_utok", "output"),
    ("cache_read_utok", "cache_read"),
    ("cache_write_utok", "cache_write"),
];

/// A per-token rate as a plane card's `units.<class>` holds it, the identical figure: an integer
/// when whole, else its exact decimal text (a unit rate refuses a bare float).
fn exact_unit_rate(rate: &serde_json::Value) -> serde_json::Value {
    let rate = rate.as_f64().expect("a per-token rate is a number");
    if rate.fract() == 0.0 {
        serde_json::json!(rate as u64)
    } else {
        serde_json::json!(rate.to_string())
    }
}

/// Move a card entry's 1.5.5 per-token fields under its `units:`, each at its identical figure, and
/// return those units. A plane card prices every class under `units:` (an unpriced class is not
/// defaulted), so an omitted write rate is first spelled at the input rate 1.5.5 priced it at.
fn units_of(
    row: &mut serde_json::Map<String, serde_json::Value>,
) -> &mut serde_json::Map<String, serde_json::Value> {
    if !row.contains_key("cache_write_utok") {
        if let Some(input) = row.get("input_utok").cloned() {
            row.insert("cache_write_utok".to_string(), input);
        }
    }
    let mut priced = serde_json::Map::new();
    for (field, class) in TOKEN_RATE_CLASSES {
        if let Some(rate) = row.remove(field) {
            priced.insert(class.to_string(), exact_unit_rate(&rate));
        }
    }
    let units = row
        .entry("units")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .expect("explicit named unit rates");
    for (class, rate) in priced {
        assert!(
            units.insert(class, rate).is_none(),
            "a class is priced once"
        );
    }
    units
}

/// `entry` as the LLM plane's card holds it: its per-token figures under `units:` ([`units_of`]).
/// What a signed rate-history amendment of an llm lane states, so it prices as the configured card.
pub(super) fn plane_entry(
    entry: busbar_kernel::config::RateEntryCfg,
) -> busbar_kernel::config::RateEntryCfg {
    let mut row = match serde_json::to_value(entry).expect("a rate entry serializes") {
        serde_json::Value::Object(row) => row,
        other => panic!("a rate entry is an object: {other}"),
    };
    units_of(&mut row);
    serde_json::from_value(serde_json::Value::Object(row)).expect("the plane entry reads back")
}

/// [`complete_usage_fixture`] over a JSON-facade document (#162): the round trip through this file's value type
/// stays here, so a caller on the facade never names it.
pub(super) fn complete_usage_fixture_facade(
    document: &mut busbar_contract::json::Value,
    directory: &std::path::Path,
    model_providers: &[(&str, &str)],
) -> std::collections::HashMap<String, busbar_kernel::config::ProviderDef> {
    let mut shared: serde_json::Value =
        serde_json::from_str(&document.to_string()).expect("the facade document is JSON");
    let defs = complete_usage_fixture(&mut shared, directory, model_providers);
    *document = busbar_contract::json::parse_value(shared.to_string().as_bytes())
        .expect("the completed document is JSON");
    defs
}

pub(super) fn complete_usage_fixture(
    document: &mut serde_json::Value,
    directory: &std::path::Path,
    model_providers: &[(&str, &str)],
) -> std::collections::HashMap<String, busbar_kernel::config::ProviderDef> {
    const UNUSED_CLASSES: &[&str] = &[
        "search_units",
        "classifications",
        "web_fetch_requests",
        "unitemized_tokens",
        "images",
        "audio_ms",
        "guardrail_automated_reasoning_policies",
        "guardrail_automated_reasoning_policy_units",
        "guardrail_content_policy_image_units",
        "guardrail_content_policy_units",
        "guardrail_contextual_grounding_policy_units",
        "guardrail_sensitive_information_policy_free_units",
        "guardrail_sensitive_information_policy_units",
        "guardrail_topic_policy_units",
        "guardrail_word_policy_units",
    ];
    let credential = directory.join("usage-upstream-credential");
    std::fs::write(&credential, b"unused-usage-fixture-upstream-credential")
        .expect("the usage fixture writes its file-backed upstream credential");
    // ROOT-TERM-CUT: the members, the card and the fees are the LLM plane's own, in its `pools`
    // block; the providers stay core's.
    for (model, provider) in model_providers {
        document["providers"][*provider] = serde_json::json!({
            "protocol": "openai", "base_url": "http://127.0.0.1:1", "api_key": {"file":credential},
        });
        document["pools"]["models"][*model] = serde_json::json!({"provider":provider});
    }
    let card = document["pools"]["rate_card"]
        .as_object_mut()
        .expect("the usage fixture's plane block has a rate card");
    assert_eq!(
        card.len(),
        model_providers.len(),
        "every original priced model is declared"
    );
    for (model, _) in model_providers {
        let row = card
            .get_mut(*model)
            .expect("the original model's token rates remain")
            .as_object_mut()
            .expect("a rate entry is an object");
        let units = units_of(row);
        for class in UNUSED_CLASSES {
            units
                .entry((*class).to_string())
                .or_insert_with(|| serde_json::json!(0));
        }
    }
    model_providers
        .iter()
        .map(|(_, provider)| {
            (
                (*provider).to_string(),
                json::from_value(&json::json!({
                    "protocol": "openai", "base_url": "http://127.0.0.1:1",
                }))
                .expect("the usage provider's actual catalog definition parses"),
            )
        })
        .collect()
}

#[tokio::test]
async fn the_usage_read_prices_through_the_kernels_rate_dater() {
    const CHILD: &str = "BUSBAR_ADMIN_DATED_READ_CHILD";
    const WITNESS: &str = "actual root dated usage read completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    crate::dist_root_install::install();
    assert!(
        crate::root::kernel::ROOT_CARD.history().is_none(),
        "the isolated product process starts without a dated card"
    );

    let store_library = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&store_library).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &store_library,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let directory = plugins::scratch("admin-dated-usage-actual-store");
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(store_library).expect("the actual Store artifact reads"),
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let operator = crate::root::test_plugins::bind_operator();
    let mut document = serde_json::json!({
        "providers": {},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "pools": {"rate_card": BTreeMap::from([(
            LANE,
            busbar_kernel::config::RateEntryCfg { input_utok: 10.0, ..Default::default() },
        )])},
        "advanced": {  },
    });
    let provider_defs = complete_usage_fixture(&mut document, &directory, &[(LANE, PROVIDER)]);
    let mut current_document = document.clone();
    current_document["pools"]["rate_card"][LANE]["units"]["input"] = serde_json::json!(1);
    // 1.5.5 priced the omitted write rate at the input rate: the current card lowers both.
    current_document["pools"]["rate_card"][LANE]["units"]["cache_write"] = serde_json::json!(1);
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &provider_defs)
        .expect("the actual admin deployment resolves");
    let current_deploy = busbar_kernel::config::deploy_from_deserializer(
        current_document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the current lower-rate deployment parses");
    let current_config = busbar_kernel::config::resolve(&current_deploy, &provider_defs)
        .expect("the current lower-rate deployment resolves");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let crate::root::min3_boot::fixture::Admitted {
        core: anchor,
        rules,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual Store opens the configuration authority")
        .admit()
        .await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional configuration records");
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config.clone(),
        Some(overlay.clone()),
        HashSet::new(),
        HashSet::new(),
        (None, None),
        None,
        &rules,
        Some(anchor),
        true,
    )
    .await
    .expect("the real root composes the configured Store and admin application");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds the opening rate and usage recovery");
    limits
        .keep()
        .await
        .expect("the historical boot card activates in its Store");
    let dated_key = crate::root::kernel::ROOT_CARD
        .history()
        .expect("the actual Store-backed dated history is loaded")
        .head_key()
        .expect("the historical boot card has a stable entry key");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(current_config),
        plugin_config,
        Some(overlay),
        HashSet::new(),
        HashSet::new(),
        (None, None),
        Some(&app),
        &rules,
        None,
        false,
    )
    .await
    .expect("the normal reload builds the current lower rate on the same actual Store");
    limits
        .keep()
        .await
        .expect("the current card activates after the historical card");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    assert_ne!(
        crate::root::kernel::ROOT_CARD.history().unwrap().head_key(),
        Some(dated_key),
        "the current rate has its own entry; the old bucket must still price through the earlier card"
    );
    let bucket = busbar_kernel::governance::metering_bucket(busbar_kernel::store::now())
        - METERING_BUCKET_SECS;
    app.governance
        .as_ref()
        .expect("the actual Store opened governance")
        .core_store()
        .expect("the actual Store remains admitted")
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: 0,
            usage_units: Default::default(),
            key_id: "vk_dated_read".into(),
            bucket,
            model: llm_lane(LANE),
            provider: PROVIDER.into(),
            tokens_input: i128::from(TOKENS),
            tokens_output: 0,
            tokens_cache_read: 0,
            tokens_cache_write: 0,
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: 0,
        })
        .await
        .expect("the real Store accepts the metering delta");
    let (_data, admin, _handle) = busbar_kernel::build_split_routers_with_limits(
        crate::root::real_store::hydrated(Arc::new(app)).await,
        1 << 20,
        0,
        false,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let addr = listener.local_addr().expect("an address");
    let serving = tokio::spawn(async move { axum::serve(listener, admin).await });
    let response = crate::root::test_plugins::operator_client()
        .get(format!("http://{addr}/api/v1/admin/usage?window={bucket}"))
        .send()
        .await
        .expect("the surface answers");
    assert_eq!(response.status().as_u16(), 200, "the usage read answers");
    let body =
        json::parse_value(&response.bytes().await.expect("a JSON body")).expect("a JSON body");
    assert_eq!(
        body["total"]["spend_micros"],
        json::json!(10 * TOKENS),
        "the row prices at the card the kernel's dated history holds for its instant (10 a \
         token), not the current card (1 a token): {body}"
    );
    assert_eq!(
        body["rate_card_version"],
        json::json!(dated_key.hex()),
        "the response names the history entry that priced it: {body}"
    );
    let key = dated_key.hex();
    let replay = crate::root::test_plugins::operator_client()
        .get(format!(
            "http://{addr}/api/v1/admin/usage?window={bucket}&as_of={key}"
        ))
        .send()
        .await
        .expect("the keyed usage replay answers");
    assert_eq!(replay.status().as_u16(), 200);
    let replay =
        json::parse_value(&replay.bytes().await.expect("a JSON replay")).expect("a JSON replay");
    assert_eq!(replay["total"], body["total"]);
    assert_eq!(replay["rate_card_version"], body["rate_card_version"]);
    assert!(
        replay["as_of"].is_u64(),
        "response freshness remains numeric"
    );
    for invalid in [
        "0",
        "1",
        "42",
        "not-a-key",
        "gggggggggggggggggggggggggggggggggggggggg",
        "ffffffffffffffffffffffffffffffffffffffff",
    ] {
        let response = crate::root::test_plugins::operator_client()
            .get(format!(
                "http://{addr}/api/v1/admin/usage?window={bucket}&as_of={invalid}"
            ))
            .send()
            .await
            .expect("an invalid snapshot request answers");
        assert_eq!(
            response.status().as_u16(),
            400,
            "invalid boundary {invalid} must be refused"
        );
    }
    serving.abort();
    println!("{WITNESS}");
}
