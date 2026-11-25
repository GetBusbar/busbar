// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH, freeze bar 3 (designer 1A-switch, BAR13): after the flip a bucket's spend is the
//! frozen shared base PLUS every node's usage rows PLUS every correction row, read as one total by
//! THE ONE READER (`batch::bucket_totals`). The kernel test (`admin_usage_cold_tests`) calls the
//! governance functions; this one asks the REAL admin route, `GET /api/v1/admin/groups/{name}/usage`,
//! on the served native admin listener, over the Store boot admitted.

use crate::root::test_plugins as plugins;
use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use busbar_kernel::governance::persistence::node_cells::{
    family_index_put, family_put, Counter, UsageCell, NODE_USAGE,
};
use busbar_kernel::persistence::import_target::r0::{Access, Commit, Outcome};
use std::collections::BTreeMap;
use std::sync::Arc;

/// `off_path/governance/correction_rows.rs` `NODE_CORRECTION` (crate-private there): the family a
/// cold correction writes its signed rows to.
const NODE_CORRECTION: busbar_contract::persistence::NamespaceId =
    busbar_contract::persistence::NamespaceId(*b"busbar.nodecor1\0");

const GROUP: &str = "acme";

/// `rows` (family, node, signed total) on the request counter of `bucket` at `window`, committed
/// blind beside each family's partition index, as the money writer and a cold correction commit.
async fn commit_rows(
    core: &Arc<busbar_kernel::persistence::facade::CoreStore>,
    bucket: &str,
    window: u64,
    rows: &[(busbar_contract::persistence::NamespaceId, u64, i128)],
) {
    let requests = UsageCell {
        bucket: bucket.to_owned(),
        window,
        lane: String::new(),
        counter: Counter::Requests,
        era: String::new(),
    };
    let mut mutations = Vec::new();
    for (family, node, total) in rows {
        mutations.push(family_put(*family, &requests, *node, *total).expect("a node row"));
        mutations.push(family_index_put(*family, window).expect("its partition index"));
    }
    commit_mutations(core, mutations).await;
}

/// `mutations` (node rows and their partition indexes) committed blind in one commit, a repeated
/// address once.
async fn commit_mutations(
    core: &Arc<busbar_kernel::persistence::facade::CoreStore>,
    mutations: Vec<busbar_contract::persistence::Mutation>,
) {
    let mut commit = Commit::default();
    for mutation in mutations {
        let busbar_contract::persistence::Mutation::Put { address, value } = mutation else {
            panic!("node rows are puts");
        };
        if commit.put.iter().any(|(held, _)| *held == address) {
            continue;
        }
        commit.put.push((
            address,
            busbar_contract::secure::SecureVec::from(
                value.expose(&busbar_kernel::seal::lend()).clone(),
            ),
        ));
    }
    assert_eq!(
        Access::new(Arc::clone(core))
            .commit(commit)
            .await
            .expect("the node rows commit"),
        Outcome::Applied
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_admin_group_usage_route_answers_the_frozen_base_plus_every_node_s_rows_and_a_correction(
) {
    const CHILD: &str = "BUSBAR_ADMIN_USAGE_COLD_ROUTE_CHILD";
    const WITNESS: &str = "admin usage cold route assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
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
        "admin-usage-cold-route-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    let operator_token = directory.join("operator-token");
    let signing_key = directory.join("signing-key");
    std::fs::write(&operator_token, "admintok").unwrap();
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "pools": {"rate_card": BTreeMap::from([("m", super::admin_usage_history::token_entry(10_000, 10_000, 0, 10_000))])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture_facade(
        &mut document,
        &directory,
        &[("m", "usage-store-fixture")],
    );
    // A lifetime window: the read cannot cross a window edge while the test runs.
    document["groups"] =
        json::json!({ (GROUP): { "limits": [{ "requests": 100, "per": "total" }] } });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .providers(provider_defs),
    )
    .await;
    let bucket = app
        .cost
        .group_named(GROUP)
        .expect("the served group")
        .buckets
        .first()
        .expect("its lifetime bucket")
        .bucket_id
        .clone();
    let window = busbar_kernel::governance::budget_window("total", busbar_kernel::store::now());
    let core = prepared.core();
    // The frozen shared base (what the old path wrote before the flip): 10 requests.
    core.ledger()
        .put_usage(
            &bucket,
            window,
            &busbar_contract::records::UsageLedger {
                requests: 10,
                ..Default::default()
            },
        )
        .await
        .expect("the frozen base");
    // After the flip: node 1 commits 3, node 2 commits 4, a cold correction (node 3) takes 2 away.
    commit_rows(
        &core,
        &bucket,
        window,
        &[
            (NODE_USAGE, 1, 3),
            (NODE_USAGE, 2, 4),
            (NODE_CORRECTION, 3, -2),
        ],
    )
    .await;
    let (addr, server, _kept) = prepared.serve(app).await.into_parts();

    let response = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/admin/groups/{GROUP}/usage"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "group usage answered: {body}");
    let view = json::parse_value(body.as_bytes()).expect("a JSON answer");
    assert_eq!(
        view["buckets"][0]["requests"].as_u64(),
        Some(10 + 3 + 4 - 2),
        "the route answers the one reader's total (base + both nodes + the correction), never \
         the frozen base alone: {body}"
    );
    server.abort();
    println!("{WITNESS}");
}

/// One admin read on the served listener, answered 200 with a JSON body.
async fn admin_get(addr: std::net::SocketAddr, path: &str) -> json::Value {
    let response = reqwest::Client::new()
        .get(format!("http://{addr}{path}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "{path} answered: {body}");
    json::parse_value(body.as_bytes()).expect("a JSON answer")
}

/// The REQUESTS counter and the INPUT tokens (micro-units) the one reader reads COMMITTED in the
/// Store for `bucket` at `window`.
async fn committed_cell(
    core: &Arc<busbar_kernel::persistence::facade::CoreStore>,
    bucket: &str,
    window: u64,
) -> (u64, i128) {
    let totals = busbar_kernel::governance::batch::bucket_totals(core, bucket, window)
        .await
        .expect("the one reader reads");
    let input = totals
        .plain
        .lanes
        .iter()
        .map(|lane| {
            busbar_contract::count::Count::from_stored(
                lane.usage_units.get("input").copied().unwrap_or(0),
                lane.scale,
            )
            .expect("a stored count decodes")
            .micros()
        })
        .sum();
    (totals.plain.requests, input)
}

/// Whole tokens in exact micro-units (a node row's unit counter and the reader's counts).
fn tokens(n: i128) -> i128 {
    n * 1_000_000
}

/// FREEZE BAR 3, the route level (designer 1A-switch 16:15, item 3; money doctor DIFF4 (d)): after
/// the flip the REAL admin answers read every node's rows, every correction, each dated era at its
/// own pricing version, a below-zero segment as zero, and the counts still in a node's memory.
///
/// Over the production boot and the actual Store (the node's money flusher on a 600 s interval, so
/// nothing commits unless a configuration publish changes the interval: a publish that changes it
/// makes the flusher tick at once):
/// - THIS NODE spends on group `acme`: one admission and 1,000 input tokens on lane `m` under card
///   A (10 micro-units a token), committed by its money writer (a publish moves the interval). Its
///   committed metering row carries card A's era (`priced_from_ms`) and its pricing version.
/// - A SECOND NODE's metering rows (the same identity: 500 tokens, one request) are committed.
/// - A COLD CORRECTION takes 200 tokens off the spend, in card A's era (its adjustment rows).
/// - The card is EDITED to card B (1 micro-unit a token): the committed spend keeps card A.
/// - A LIVE admission on `acme` is left in this node's memory, uncommitted.
/// - Group `beta` holds only other nodes' rows: 4 requests and 30,000 input tokens of node 2,
///   and a node-3 output segment of -7 tokens: below zero.
///
/// The figures, from those inputs:
/// - `GET /usage` (metering, adjustments folded): (1,000 + 500 - 200) x 10 = 13,000 micro-units,
///   priced by card A's entry (`rate_card_version`), not card B (1,300) and not without the second
///   node (8,000) or the correction (15,000);
/// - `GET /groups/acme/usage`: 2 requests (1 committed + 1 in memory; the Store holds 1);
/// - `GET /groups/beta/usage`: 4 requests and 30,000 x 10 = 300,000 micro-units = 30 minor units;
///   the -7 output tokens (70 micro-units at card A) read as zero, else 29.
#[tokio::test(flavor = "current_thread")]
async fn the_admin_usage_answers_read_every_node_each_era_a_below_zero_segment_and_live_counts() {
    use busbar_kernel::governance::persistence::node_cells::{MeterCell, NODE_METERING};
    use busbar_kernel::rate_apply::RateEpoch;
    const CHILD: &str = "BUSBAR_ADMIN_USAGE_COLD_ROUTE_ERAS_CHILD";
    const WITNESS: &str = "admin usage cold route eras assertions completed";
    const BETA: &str = "beta";
    const KEY: &str = "vk_cold_route";
    isolated!(CHILD, WITNESS, witness = "usage");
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
        "admin-usage-cold-route-eras-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    let operator_token = directory.join("operator-token");
    let signing_key = directory.join("signing-key");
    std::fs::write(&operator_token, "admintok").unwrap();
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "pools": {"rate_card": BTreeMap::from([("m", super::admin_usage_history::token_entry(10_000, 10_000, 0, 10_000))])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": { "usage_flush_interval_ms": 600_000 },
    });
    document["identity-providers"][operator] = json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture_facade(
        &mut document,
        &directory,
        &[("m", "usage-store-fixture")],
    );
    // Lifetime windows: no read crosses a window edge while the test runs.
    document["groups"] = json::json!({
        (GROUP): { "limits": [{ "requests": 100, "per": "total" }] },
        (BETA): { "limits": [{ "requests": 100, "per": "total" }] },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .providers(provider_defs),
    )
    .await;
    let bucket_of = |group: &str| {
        app.cost
            .group_named(group)
            .expect("the served group")
            .buckets
            .first()
            .expect("its lifetime bucket")
            .bucket_id
            .clone()
    };
    let (acme, beta) = (bucket_of(GROUP), bucket_of(BETA));
    let now = busbar_kernel::store::now();
    let window = busbar_kernel::governance::budget_window("total", now);
    let day = busbar_kernel::governance::metering_bucket(now);
    let lane = super::admin_usage_history::llm_lane("m");
    let core = prepared.core();
    let gov = app
        .governance
        .clone()
        .expect("the actual Store opened governance");
    let cost = Arc::clone(&app.cost);
    let served = prepared.serve(app).await;
    let addr = served.addr;
    let this_node = busbar_kernel::persistence::boot_identity::live()
        .expect("boot published its node")
        .node();
    let (second, third) = (this_node + 1_000, this_node + 2_000);
    let key = busbar_contract::records::VirtualKey {
        id: KEY.into(),
        generation_hash: format!("hash-{KEY}"),
        name: KEY.into(),
        enabled: true,
        group: Some(GROUP.into()),
        ..Default::default()
    };
    core.identity().put_key(&key).await.expect("the key");

    // THIS NODE's spend under card A, and card A's era and entry.
    let spent_ms = busbar_kernel::store::now_ms();
    let era_a = crate::root::kernel::PriceTableRepricer.era_at(spent_ms);
    let version_a = crate::root::kernel::ROOT_RATE_CARD
        .history()
        .expect("the boot's dated history")
        .head_key()
        .expect("card A's entry")
        .hex();
    // FLEET-FIRST-LEASE (designer 1A 04:17, (i)): acme's lease is warmed and claimed by the boot's
    // renewal off the request path, and until that first claim lands a cold lease refuses (fails
    // closed, charging nothing). So the admission waits for the claim, bounded, then is admitted.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let grant = loop {
        match gov.try_admit(&cost, &key, "", now) {
            Ok(grant) => break grant,
            Err(refused) => assert!(
                std::time::Instant::now() < deadline,
                "admitted on acme once the boot's first claim landed: {refused:?}"
            ),
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    drop(grant);
    gov.record_usage(
        &cost,
        &key,
        "",
        &lane,
        &BTreeMap::from([("input".to_string(), 1_000u64)]),
        now,
    );
    // THE COLD COMMIT: a publish that changes the interval makes the money flusher tick at once.
    served
        .publish_document(
            |document| {
                document["advanced"]["usage_flush_interval_ms"] = json::json!(600_001);
            },
            |_| {},
        )
        .await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while committed_cell(&core, &acme, window).await != (1, tokens(1_000)) {
        assert!(
            std::time::Instant::now() < deadline,
            "this node's money writer commits its admission and its 1,000 tokens"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // ITS METERING ROW: card A's era and its pricing version, committed.
    let rows = gov
        .metering_for_async(day)
        .await
        .expect("the day's metering");
    let row = rows
        .iter()
        .find(|row| row.key_id == KEY)
        .expect("this node's committed metering row")
        .clone();
    assert_eq!(
        row.priced_from_ms, era_a.effective_from,
        "the row is dated by card A's era: {row:?}"
    );
    assert!(
        !row.pricing_version.is_empty(),
        "the row carries card A's pricing version: {row:?}"
    );

    // A SECOND NODE's metering rows on the same identity: 500 tokens and one request.
    let meter = |counter: Counter| MeterCell {
        day,
        key_id: row.key_id.clone(),
        lane: row.lane.clone(),
        provider: row.provider.clone(),
        priced_from_ms: row.priced_from_ms,
        key_group_at_use: row.key_group_at_use.clone(),
        pricing_version: row.pricing_version.clone(),
        counter,
    };
    commit_mutations(
        &core,
        vec![
            family_put(
                NODE_METERING,
                &meter(Counter::Unit("input".into())),
                second,
                tokens(500),
            )
            .expect("a node metering row"),
            family_put(NODE_METERING, &meter(Counter::Requests), second, 1)
                .expect("a node metering row"),
            family_index_put(NODE_METERING, day).expect("its partition index"),
        ],
    )
    .await;

    // A COLD CORRECTION of 200 tokens, in card A's era (its correction and adjustment rows).
    let delta = BTreeMap::from([("input".to_string(), -200i64)]);
    gov.adjust_usage_async(
        &cost,
        &busbar_kernel::governance::Adjustment {
            key_id: KEY,
            set: "",
            lane: &lane,
            entry_era: era_a.effective_from,
            entry_id: era_a.entry_id,
            rate_card_epoch_ms: spent_ms,
            delta: &delta,
            now: busbar_kernel::store::now(),
        },
    )
    .await
    .expect("the store reads")
    .expect("the correction lands in card A's era");

    // GROUP BETA: only other nodes' rows; node 3's output segment reads below zero.
    let cell = |lane: &str, counter: Counter| UsageCell {
        bucket: beta.clone(),
        window,
        lane: lane.to_owned(),
        counter,
        era: String::new(),
    };
    commit_mutations(
        &core,
        vec![
            family_put(NODE_USAGE, &cell("", Counter::Requests), second, 4).expect("a node row"),
            family_put(
                NODE_USAGE,
                &cell(&lane, Counter::Unit("input".into())),
                second,
                tokens(30_000),
            )
            .expect("a node row"),
            family_put(
                NODE_USAGE,
                &cell(&lane, Counter::Unit("output".into())),
                third,
                tokens(-7),
            )
            .expect("a node row"),
            family_index_put(NODE_USAGE, window).expect("its partition index"),
        ],
    )
    .await;
    let view = admin_get(addr, &format!("/api/v1/admin/groups/{BETA}/usage")).await;
    assert_eq!(
        view["buckets"][0]["requests"].as_u64(),
        Some(4),
        "beta reads the second node's requests: {view}"
    );
    assert_eq!(
        view["buckets"][0]["spend_cents"].as_i64(),
        Some(30),
        "beta: 30,000 tokens at card A = 30; the -7 output segment reads as zero (else 29): {view}"
    );

    // THE CARD EDIT: card B (1 micro-unit a token) from now on; the interval stays 600,001 ms.
    served
        .publish_document(
            |document| {
                document["advanced"]["usage_flush_interval_ms"] = json::json!(600_001);
                document["pools"]["rate_card"]["m"]["units"]["input"] = json::json!(1);
                document["pools"]["rate_card"]["m"]["units"]["cache_write"] = json::json!(1);
            },
            |_| {},
        )
        .await;
    assert_ne!(
        crate::root::kernel::ROOT_RATE_CARD
            .history()
            .expect("the dated history")
            .head_key()
            .map(|key| key.hex()),
        Some(version_a.clone()),
        "card B is a new entry"
    );
    std::thread::sleep(std::time::Duration::from_millis(2));

    // A LIVE admission on acme, left in this node's memory (the flusher sleeps 600 s).
    let cost = Arc::clone(&served.current().cost);
    drop(
        gov.try_admit(&cost, &key, "", busbar_kernel::store::now())
            .expect("admitted"),
    );
    assert_eq!(
        committed_cell(&core, &acme, window).await.0,
        1,
        "the second admission is not committed: it is in this node's memory only"
    );

    // THE METERING AND ADJUSTMENTS ANSWER.
    let usage = admin_get(addr, &format!("/api/v1/admin/usage?window={day}")).await;
    assert_eq!(
        usage["total"]["spend_micros"].as_i64(),
        Some((1_000 + 500 - 200) * 10),
        "both nodes' metering, the correction folded, priced at card A's era: {usage}"
    );
    assert_eq!(
        usage["rate_card_version"].as_str(),
        Some(version_a.as_str()),
        "priced by card A's entry, not card B's: {usage}"
    );
    let by_key = usage["by_key"]
        .as_array()
        .expect("the per-key rows")
        .iter()
        .find(|row| row["id"] == KEY)
        .expect("the key's row")
        .clone();
    assert_eq!(
        by_key["spend_micros"].as_i64(),
        Some(13_000),
        "the key's row: {usage}"
    );

    // THE LIVE ANSWER: the committed admission and the one in memory.
    let view = admin_get(addr, &format!("/api/v1/admin/groups/{GROUP}/usage")).await;
    assert_eq!(
        view["buckets"][0]["requests"].as_u64(),
        Some(2),
        "acme answers the committed admission and the one still in memory: {view}"
    );
    assert_eq!(
        committed_cell(&core, &acme, window).await.0,
        1,
        "and the Store still holds only the committed one"
    );
    served.stop().await;
    println!("{WITNESS}");
}
