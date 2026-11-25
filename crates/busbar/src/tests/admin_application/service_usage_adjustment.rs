// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_contract::json::{self, JsonValueTrait};
use busbar_contract::records::VirtualKey;
use busbar_kernel::governance::{AdjustRefused, Adjustment, GovState};
use std::collections::BTreeMap;
use std::sync::Arc;

const LANE: &str = "m-priced-chat";
const PROVIDER: &str = "priced-chat";
const TOKENS: u64 = 1_000;
const RATE_EARNED: f64 = 2.5;
const RATE_CURRENT: f64 = 1.0;

/// A micro-unit per-token rate as the exact nano-units the card holds.
fn nanos(micro_per_token: f64) -> u64 {
    (micro_per_token * 1000.0).round() as u64
}

#[tokio::test]
async fn an_adjust_of_a_units_counts_moves_the_served_usage_figure() {
    const CHILD: &str = "BUSBAR_SERVICE_ADJUST_USAGE_CHILD";
    const WITNESS: &str = "actual durable adjustment assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    const ADJUSTED_KEY: &str = "vk_adjust_404";
    let day = busbar_kernel::governance::metering_bucket(busbar_kernel::store::now())
        - 3 * busbar_kernel::governance::METERING_BUCKET_SECS;
    let served_at = day + 5;
    crate::dist_root_install::install();
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "admin-service-adjust-usage-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let operator_token = directory.join("operator-token");
    let signing_key = directory.join("signing-key");
    std::fs::write(&operator_token, "admintok").unwrap();
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let mut document = serde_json::json!({
        "providers": {},
        "pools": {"rate_card": BTreeMap::from([(LANE, super::admin_usage_history::token_entry(
            nanos(RATE_EARNED), 0, 0, nanos(RATE_EARNED),
        ))])},
        "groups": {},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture(
        &mut document,
        &directory,
        &[(LANE, PROVIDER)],
    );
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    // Served on the native admin listener, where the operator credential is judged (a plain
    // `axum::serve` of `build_router` has no native admin authority and answers it 401). The
    // fixture boots the Store, binds the node book and the rate history at the earned rate.
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            plugin_config.clone(),
        )
        .without_overlay()
        .providers(provider_defs.clone()),
    )
    .await;
    document["pools"]["rate_card"] = serde_json::to_value(BTreeMap::from([(
        LANE,
        super::admin_usage_history::token_entry(nanos(RATE_CURRENT), 0, 0, nanos(RATE_CURRENT)),
    )]))
    .unwrap();
    let current = busbar_kernel::config::deploy_from_deserializer(
        document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the current deployment parses");
    let current = busbar_kernel::config::resolve(&current, &provider_defs)
        .expect("the current deployment resolves");
    // The candidate's secrets (the signing key file) open through the root's own bootstrap
    // owners of the current document; the serving App's rules carry no secret plan.
    let owned = crate::root::real_store::owned_rules(&current, &plugin_config, rules).await;
    let (next, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(current),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        Some(&app),
        &owned,
        Some(prepared.core()),
        false,
    )
    .await
    .expect("the actual current configuration rebuilds against the same Store");
    limits
        .keep()
        .await
        .expect("the actual current rates commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = next;
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store opened governance")
        .clone();
    let store = gov.core_store_handle().expect("actual admitted CoreStore");
    assert!(
        store.authority().is_ok(),
        "the actual native Store is admitted for mandatory atomic correction commits"
    );
    let calls = gov
        .core_store_handle()
        .expect("the actual Store calls remain attached");
    let key = VirtualKey {
        id: ADJUSTED_KEY.into(),
        generation_hash: format!("h:{ADJUSTED_KEY}"),
        name: "adjusted".into(),
        enabled: true,
        revision: 1,
        ..Default::default()
    };
    store
        .identity()
        .put_key(&key)
        .await
        .expect("the actual Store persists the key");
    // A priced unit is metered, served and corrected on the plane's qualified lane. The row
    // written by hand is the served request's metering only (its request counts): the class
    // counts are metered ONCE, by the accrual that ledgers them (`record_usage_served_in_era`,
    // kernel `meter_classes`), and the served node's money writer commits them with the counts
    // as one tail. Seeding the input count here as well counted the served 1,000 twice:
    // (2,000, 5,000).
    let lane = super::admin_usage_history::llm_lane(LANE);
    store
        .ledger()
        .add_metering(&busbar_contract::records::MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: ADJUSTED_KEY.into(),
            bucket: day,
            lane: lane.clone(),
            provider: PROVIDER.into(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: 0,
            usage_units: BTreeMap::new(),
        })
        .await
        .expect("the actual Store retains the metering delta");
    gov.refresh_async().await.expect("the actual key refreshes");
    let cost = app.cost.clone();
    let units = BTreeMap::from([(busbar_contract::test_units::UNIT_INPUT.to_string(), TOKENS)]);
    gov.record_usage_served_in_era(
        &cost,
        &key,
        "",
        &lane,
        None,
        &units,
        served_at,
        busbar_kernel::cost::RawRateEra::legacy(0),
    );
    let served = prepared.serve(app).await;
    // THE COLD PATH (FX-B8, BLOCKER 8; was `assert!(flush_budgets_final() > 0)` on a no-op that
    // answered 0): the recorded budget left in a money tail to the node's book, and the served
    // node's money flusher commits it as the node's own rows. The actual Store confirms it through
    // the one reader before any correction.
    let recorded = busbar_contract::count::Count::from(TOKENS).micros();
    let mut attempts = 0;
    loop {
        let row = busbar_kernel::governance::batch::bucket_totals(&store, ADJUSTED_KEY, 0)
            .await
            .expect("the actual Store reads the key's bucket")
            .plain;
        let input = row
            .lanes
            .iter()
            .filter(|held| held.lane == lane)
            .map(|held| {
                busbar_contract::count::Count::from_stored(
                    held.usage_units
                        .get(busbar_contract::test_units::UNIT_INPUT)
                        .copied()
                        .unwrap_or(0),
                    held.scale,
                )
                .expect("a stored count decodes")
                .micros()
            })
            .sum::<i128>();
        if input == recorded {
            break;
        }
        assert!(
            input < recorded,
            "the actual Store holds more than the recorded budget: {row:?}"
        );
        attempts += 1;
        assert!(
            attempts < 200,
            "the actual Store never confirmed the recorded budget before correction: {row:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let addr = served.addr;
    let client = reqwest::Client::new();
    async fn total(client: &reqwest::Client, addr: std::net::SocketAddr, day: u64) -> json::Value {
        let response = client
            .get(format!("http://{addr}/api/v1/admin/usage?window={day}"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        json::parse_value(&response.bytes().await.unwrap()).unwrap()["total"].clone()
    }
    let before = total(&client, addr, day).await;
    assert_eq!(
        (
            before["classes"]["input"]["count"].as_u64().unwrap(),
            before["spend_micros"].as_i64().unwrap()
        ),
        (1_000, 2_500)
    );
    let adjust = |key_id: &'static str, by: i64| {
        let gov = gov.clone();
        let cost = cost.clone();
        let lane = lane.clone();
        async move {
            let delta = BTreeMap::from([(busbar_contract::test_units::UNIT_INPUT.to_string(), by)]);
            gov.adjust_usage_async(
                &cost,
                &Adjustment {
                    key_id,
                    set: "",
                    lane: &lane,
                    entry_era: 0,
                    entry_id: None,
                    rate_card_epoch_ms: served_at * 1_000,
                    delta: &delta,
                    now: busbar_kernel::store::now(),
                },
            )
            .await
            .expect("the actual Store reads")
        }
    };
    assert!(
        matches!(
            adjust(ADJUSTED_KEY, -1_001).await,
            Err(AdjustRefused::Exceeds { .. })
        ),
        "an adjustment past the metered count is refused"
    );
    assert_eq!(
        total(&client, addr, day).await["spend_micros"],
        2_500,
        "a refused adjustment moves nothing"
    );
    assert_eq!(adjust(ADJUSTED_KEY, -200).await, Ok(()));
    let after = total(&client, addr, day).await;
    assert_eq!(
        (
            after["classes"]["input"]["count"].as_u64().unwrap(),
            after["spend_micros"].as_i64().unwrap()
        ),
        (800, 2_000),
        "the served figure prices the adjusted counts: 800 x 2.5"
    );
    let restarted = Arc::new(
        GovState::new_with_core(store, None, None)
            .await
            .expect("governance restarts against the same actual Store"),
    );
    assert!(Arc::ptr_eq(&restarted.core_store_handle().unwrap(), &calls));
    let mut next = (*served.handle().load()).clone();
    next.governance = Some(restarted);
    served.handle().swap(Arc::new(next)).await;
    let again = total(&client, addr, day).await;
    assert_eq!(
        (
            again["classes"]["input"]["count"].as_u64().unwrap(),
            again["spend_micros"].as_i64().unwrap()
        ),
        (800, 2_000),
        "the adjustment row is durable: a restart serves the same figure"
    );
    served.stop().await;
    println!("{WITNESS}");
}
