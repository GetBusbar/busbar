// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_contract::json::{self, JsonValueTrait};
use busbar_kernel::config::groups::{LimitMetric, LimitWindow};
use busbar_kernel::config::{GroupCfg, LimitCfg};
use busbar_kernel::governance::VirtualKey;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, serde::Deserialize)]
struct GroupUsageRead {
    group: String,
    enabled: bool,
    buckets: Vec<GroupBucketRead>,
    as_of: u64,
}
#[derive(Debug, serde::Deserialize)]
struct GroupBucketRead {
    window: String,
    #[serde(rename = "member_set")]
    scope: Option<String>,
    requests: u64,
    units: Vec<UnitCountRead>,
    spend_cents: i64,
    requests_cap: Option<u64>,
    budget_cap: Option<i64>,
    budget_remaining_cents: Option<i64>,
}
#[derive(Debug, serde::Deserialize)]
struct UnitCountRead {
    unit: String,
    count: u64,
}

impl GroupBucketRead {
    /// The bucket's count of the LLM plane's declared sum (the 1.5.5 `tokens` member, now one
    /// entry of `units`); zero when the read lists no count for it.
    fn tokens(&self) -> u64 {
        self.units
            .iter()
            .find(|entry| entry.unit == "tokens")
            .map_or(0, |entry| entry.count)
    }
}

fn usage_group_cfg() -> GroupCfg {
    let limit = |metric, amount, per, pool: Option<&str>| LimitCfg {
        selected: None,
        of: None,
        metric,
        amount,
        per: Some(per),
        scope: pool.map(|value| busbar_contract::records::ScopeRef::of("pool", value)),
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    };
    GroupCfg {
        limits: vec![
            limit(LimitMetric::Requests, 5, LimitWindow::Day, None),
            limit(LimitMetric::Budget, 1_000, LimitWindow::Month, None),
            limit(
                LimitMetric::Budget,
                500,
                LimitWindow::Month,
                Some("frontier"),
            ),
        ],
        ..Default::default()
    }
}

fn usage_cost(
    groups: &std::collections::BTreeMap<String, GroupCfg>,
) -> busbar_kernel::cost::CostBasis {
    let card = std::collections::BTreeMap::from([(
        super::admin_usage_history::llm_lane("m"),
        busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 10000),
            (busbar_contract::test_units::UNIT_OUTPUT, 10000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
        ]),
    )]);
    busbar_kernel::cost::CostBasis::resolve_parts(Some(&card), 0, groups)
}

fn usage_key(group: &str) -> VirtualKey {
    VirtualKey {
        id: "vk_usage_probe".to_string(),
        generation_hash: "h:vk_usage_probe".to_string(),
        name: "usage-probe".to_string(),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: Some(group.to_string()),
        labels: Default::default(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    }
}

fn input_toks(n: u64) -> std::collections::BTreeMap<String, u64> {
    let mut m = std::collections::BTreeMap::new();
    if n != 0 {
        m.insert(busbar_contract::test_units::UNIT_INPUT.to_string(), n);
    }
    m
}

#[tokio::test]
async fn get_group_usage_splits_window_pool_buckets_and_derives_remaining() {
    const CHILD: &str = "BUSBAR_SERVICE_GROUP_USAGE_CHILD";
    const WITNESS: &str = "actual service group usage assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let groups = std::collections::BTreeMap::from([("acme".to_string(), usage_group_cfg())]);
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
        "admin-service-group-usage-{}",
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
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "pools": {"rate_card": BTreeMap::from([("m", super::admin_usage_history::token_entry(10_000, 10_000, 0, 10_000))])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture(
        &mut document,
        &directory,
        &[("m", "usage-fixture")],
    );
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .providers(provider_defs),
    )
    .await;
    let cost = Arc::new(usage_cost(&groups));
    let gov = app
        .governance
        .clone()
        .expect("the actual root built governance");
    let k = usage_key("acme");
    let lane = super::admin_usage_history::llm_lane("m");
    let now = busbar_kernel::store::now();
    gov.prepare_fleet_caps(&cost, &k, "", now).await;
    gov.try_admit(&cost, &k, "frontier", now)
        .expect("frontier request admits");
    gov.record_usage(&cost, &k, "frontier", &lane, &input_toks(100_000), now);
    gov.prepare_fleet_caps(&cost, &k, "", now).await;
    gov.try_admit(&cost, &k, "value", now)
        .expect("value request admits");
    gov.record_usage(&cost, &k, "value", &lane, &input_toks(50_000), now);

    let served = prepared.serve(app).await;
    served
        .edit_app(|app| {
            // The published selected policy is compiled for the cost model being replaced; a policy
            // bound to another cost model cannot be published, so this edit retires it with its cost.
            app.selected_policy = None;
            app.cost = cost;
            app.groups_registry = groups;
        })
        .await;
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://{addr}/api/v1/admin/groups/acme/usage"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let view: GroupUsageRead = response.json().await.expect("usage read");
    assert_eq!(view.group, "acme");
    assert!(view.enabled);
    assert!(view.as_of >= now, "as_of is the read instant");
    assert_eq!(
        view.buckets.len(),
        3,
        "three (window, pool?) buckets: {:?}",
        view.buckets
    );
    let find = |window: &str, pool: Option<&str>| {
        view.buckets
            .iter()
            .find(|b| b.window == window && b.scope.as_deref() == pool)
            .unwrap_or_else(|| panic!("bucket ({window}, {pool:?}) missing: {:?}", view.buckets))
    };

    let day = find("day", None);
    assert_eq!(day.requests, 2);
    assert_eq!(day.tokens(), 150_000);
    assert_eq!(day.requests_cap, Some(5));
    assert_eq!(day.budget_cap, None);
    assert_eq!(day.budget_remaining_cents, None);

    let month = find("month", None);
    assert_eq!(month.requests, 2);
    assert_eq!(month.tokens(), 150_000);
    assert_eq!(month.spend_cents, 150, "150k tokens at 1c/1k tokens");
    assert_eq!(month.budget_cap, Some(1_000));
    assert_eq!(month.budget_remaining_cents, Some(850));

    let frontier = find("month", Some("frontier"));
    assert_eq!(frontier.requests, 1);
    assert_eq!(frontier.tokens(), 100_000);
    assert_eq!(frontier.spend_cents, 100);
    assert_eq!(frontier.budget_cap, Some(500));
    assert_eq!(frontier.budget_remaining_cents, Some(400));

    let config_list = client
        .get(format!("http://{addr}/api/v1/admin/groups"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(config_list.status().as_u16(), 200);
    let generation = config_list.headers()[reqwest::header::ETAG].clone();
    let unchanged = client
        .get(format!("http://{addr}/api/v1/admin/groups"))
        .header("authorization", "Bearer admintok")
        .header(reqwest::header::IF_NONE_MATCH, generation.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(unchanged.status().as_u16(), 304);
    for path in ["/groups/acme/usage", "/groups?include=%75sage"] {
        let live = client
            .get(format!("http://{addr}/api/v1/admin{path}"))
            .header("authorization", "Bearer admintok")
            .header(reqwest::header::IF_NONE_MATCH, generation.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(live.status().as_u16(), 200, "{path}");
        assert!(live.headers()[reqwest::header::ETAG]
            .to_str()
            .unwrap()
            .starts_with("W/"));
    }

    // `GET /groups?include=usage`: each row carries exactly its `GET /groups/{name}/usage` body
    // (all but the read instant `as_of`), and a plain list carries no `usage` at all.
    let read = |path: String| {
        let client = client.clone();
        async move {
            let response = client
                .get(format!("http://{addr}/api/v1/admin{path}"))
                .header("authorization", "Bearer admintok")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 200, "GET {path}");
            response.json::<serde_json::Value>().await.unwrap()
        }
    };
    let mut alone = read("/groups/acme/usage".to_string()).await;
    let listed = read("/groups?include=usage".to_string()).await;
    let row = listed["items"]
        .as_array()
        .and_then(|items| items.iter().find(|g| g["name"] == "acme"))
        .unwrap_or_else(|| panic!("acme is listed: {listed}"));
    let mut included = row["usage"].clone();
    for body in [&mut alone, &mut included] {
        assert!(body.is_object(), "a usage body is an object: {body}");
        if let Some(fields) = body.as_object_mut() {
            fields.remove("as_of");
        }
    }
    assert_eq!(
        included, alone,
        "include=usage equals GET /groups/acme/usage"
    );
    let plain = read("/groups".to_string()).await;
    assert!(
        plain["items"]
            .as_array()
            .is_some_and(|items| items.iter().all(|g| g.get("usage").is_none())),
        "a plain list carries no usage: {plain}"
    );
    let bogus = client
        .get(format!("http://{addr}/api/v1/admin/groups?include=bogus"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(
        bogus.status().as_u16(),
        400,
        "an unknown include is refused"
    );
    server.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn get_group_usage_unknown_group_not_found() {
    const CHILD: &str = "BUSBAR_SERVICE_GROUP_USAGE_CHILD";
    const WITNESS: &str = "actual service group usage assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let groups = std::collections::BTreeMap::from([("acme".to_string(), usage_group_cfg())]);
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
        "admin-service-group-usage-{}",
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
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "pools": {"rate_card": BTreeMap::from([("m", super::admin_usage_history::token_entry(10_000, 10_000, 0, 10_000))])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture(
        &mut document,
        &directory,
        &[("m", "usage-fixture")],
    );
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .providers(provider_defs),
    )
    .await;
    let served = prepared.serve(app).await;
    served
        .edit_app(|app| {
            // The published selected policy is compiled for the cost model being replaced; a policy
            // bound to another cost model cannot be published, so this edit retires it with its cost.
            app.selected_policy = None;
            app.cost = Arc::new(usage_cost(&groups));
            app.groups_registry = groups;
        })
        .await;
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://{addr}/api/v1/admin/groups/ghost/usage"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404);
    let error = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(error["error"]["code"], "not_found");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ghost"),
        "{error}"
    );
    server.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn get_group_usage_governance_off_zero_usage_caps_projected() {
    const CHILD: &str = "BUSBAR_SERVICE_GROUP_USAGE_CHILD";
    const WITNESS: &str = "actual service group usage assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let groups = std::collections::BTreeMap::from([("acme".to_string(), usage_group_cfg())]);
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
        "admin-service-group-usage-{}",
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
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "pools": {"rate_card": BTreeMap::from([("m", super::admin_usage_history::token_entry(10_000, 10_000, 0, 10_000))])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture(
        &mut document,
        &directory,
        &[("m", "usage-fixture")],
    );
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .providers(provider_defs),
    )
    .await;
    let served = prepared.serve(app).await;
    served
        .edit_app(|app| {
            // The published selected policy is compiled for the cost model being replaced; a policy
            // bound to another cost model cannot be published, so this edit retires it with its cost.
            app.selected_policy = None;
            app.cost = Arc::new(usage_cost(&groups));
            app.groups_registry = groups;
            app.governance = None;
        })
        .await;
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://{addr}/api/v1/admin/groups/acme/usage"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let view: GroupUsageRead = response.json().await.expect("usage read");
    assert_eq!(
        view.buckets.len(),
        3,
        "caps still projected: {:?}",
        view.buckets
    );
    for b in &view.buckets {
        assert_eq!(b.requests, 0, "governance off = zero usage ({b:?})");
        assert_eq!(b.tokens(), 0);
        assert_eq!(b.spend_cents, 0);
        assert_eq!(
            b.budget_remaining_cents, b.budget_cap,
            "nothing spent ⇒ the whole cap remains ({b:?})"
        );
    }

    assert!(view.buckets.iter().any(|b| b.requests_cap == Some(5)));
    assert!(view
        .buckets
        .iter()
        .any(|b| b.budget_cap == Some(500) && b.scope.as_deref() == Some("frontier")));
    server.abort();
    println!("{WITNESS}");
}
