// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `/stats` lanes read the breaker serving records into (D228, STATS-LANES-FROM-SEATS), end to
//! end on the shared native-listener fixture (`native_listener_fixture.rs`): a real socket and the
//! linked plane serving one model on a loopback upstream that refuses its credential.

use super::*;

use crate::native_listener_fixture::{
    llm_lane_units, retired, with_native_fixture_serving, RateCard, MODEL, SECOND_SERVING_POOL,
    SERVING_POOL,
};
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};

/// A loopback upstream that refuses every request's credential (401, an upstream error body).
fn refusing_upstream() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the loopback upstream");
    let url = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("its address").port()
    );
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                if crate::test_common::upstream::read_request(&mut conn).is_none() {
                    return;
                }
                crate::test_common::upstream::respond(
                    &mut conn,
                    401,
                    &r#"{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"}}"#,
                );
            });
        }
    });
    url
}

/// One served chat call whose upstream refuses the credential puts the lane hard-down on the
/// breaker serving records into. A pool-scoped caller sees that lane unusable with an open
/// breaker and the host's hard-down label in `/stats`. The plane's own reason stays in the
/// breaker. A hard-down recovers on a probe, so it never sets the permanent `dead` latch
/// (docs/circuit-breaker.md "Hard-down vs transient", docs/observability.md `/stats`).
// A multi-thread runtime, as `main` boots on: the serving fixture's `{file:}` signing key is
// resolved by a synchronous reader that hands the resolve to the boot's runtime and waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stats_reports_hard_down_with_a_public_label_and_no_dead_latch() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let url = refusing_upstream();
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(1, 1, 0, 1) } }),
        per_request_fee: 0,
    };
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        let bearer = fixture.mint("stats-dead-reason", &[SERVING_POOL]).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));

        let client = reqwest::Client::new();
        let chat = client
            .post(format!("http://{addr}/v1/chat/completions"))
            .bearer_auth(&bearer)
            .json(&busbar_contract::json::json!({
                "model": SERVING_POOL,
                "messages": [{"role": "user", "content": "ping"}],
            }))
            .send()
            .await
            .expect("the native listener answers the chat call");
        let status = chat.status().as_u16();
        let body = chat.text().await.expect("the chat answer reads");
        assert_ne!(
            status, 200,
            "the refused credential is not a success: {body}"
        );
        retired(&fixture.node).await;

        let mut operator_reason = None;
        for upstream in fixture
            .app
            .load()
            .port_seats
            .iter()
            .filter_map(|seat| seat.upstream.as_ref())
        {
            upstream.lane_breakers(busbar_kernel::store::now(), &mut |lane| {
                // The breaker keys a set by its qualified id (`<plane>:pool:<n>:<name>`); match its name.
                if lane.lane == MODEL && lane.set.rsplit(':').next() == Some(SERVING_POOL) {
                    operator_reason = operator_reason.take().or(lane.reason);
                }
            });
        }
        let operator_reason = operator_reason.expect("the breaker keeps the plane's reason");

        let stats = client
            .get(format!("http://{addr}/stats"))
            .bearer_auth(&bearer)
            .send()
            .await
            .expect("the native listener answers /stats");
        assert_eq!(stats.status().as_u16(), 200, "/stats answers");
        let stats = stats.text().await.expect("the /stats body reads");
        assert!(
            !stats.contains(operator_reason.as_str()),
            "/stats keeps the plane's diagnostic private"
        );
        let stats = busbar_contract::json::parse_value(stats.as_bytes())
            .expect("/stats is a JSON document");
        let lane = stats["lanes"]
            .as_array()
            .expect("/stats states its lanes")
            .iter()
            .find(|lane| lane["model"].as_str() == Some(MODEL))
            .cloned()
            .unwrap_or_else(|| panic!("/stats states the served lane {MODEL}: {stats}"));
        assert_eq!(
            lane["dead"].as_bool(),
            Some(false),
            "a hard-down recovers on a probe, so it never sets the permanent dead latch: {lane}"
        );
        assert_eq!(
            lane["dead_reason"].as_str(),
            Some("upstream hard-down"),
            "the hard-down lane uses the host's label: {lane}"
        );
        assert_eq!(
            lane["usable"].as_bool(),
            Some(false),
            "a hard-down lane is not usable: {lane}"
        );
        assert_eq!(
            lane["breaker_state"].as_str(),
            Some("open"),
            "a hard-down lane's breaker is open: {lane}"
        );
        assert_eq!(
            lane["availability"].as_str(),
            Some("breaker_open"),
            "a hard-down lane's availability is its open breaker: {lane}"
        );
        assert!(
            lane["cooldown_remaining_s"]
                .as_u64()
                .is_some_and(|secs| secs > 0),
            "a hard-down lane counts down its sticky cooldown: {lane}"
        );
        assert!(
            lane["recovery_hint_ms"].as_u64().is_some_and(|ms| ms > 0),
            "a hard-down lane states when it may recover: {lane}"
        );
        assert_eq!(
            lane["recovery_hint_ms"].as_u64(),
            lane["cooldown_remaining_s"]
                .as_u64()
                .map(|seconds| seconds.saturating_mul(1000)),
            "the recovery hint follows the serving breaker's cooldown: {lane}"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// The value of the lane gauge `family` the scrape states for `lane` in `pool`.
fn lane_gauge(
    families: &[busbar_contract::export_calls::Family],
    family: &str,
    pool: &str,
    lane: &str,
) -> f64 {
    let labelled = |key: &str, value: &str| (key.to_string(), value.to_string());
    families
        .iter()
        .flat_map(|f| &f.samples)
        .find(|sample| {
            sample.name == family
                && sample.labels.contains(&labelled("pool", pool))
                && sample.labels.contains(&labelled("lane", lane))
        })
        .unwrap_or_else(|| panic!("the scrape states {family} for lane {lane} in pool {pool}"))
        .value
        .parse()
        .unwrap_or_else(|e| panic!("{family} is a number: {e}"))
}

/// The scrape's lane gauges (D228, LANE-HEALTH-FROM-SERVING) read the breaker serving records
/// into: after one served chat call whose upstream refused the credential, the pool's lane is
/// stated not available and its breaker not closed.
// A multi-thread runtime, as `main` boots on (see the test above).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scrape_states_a_lane_its_upstream_refused_unavailable() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    busbar_kernel::snapshot::init_for_test(Duration::from_secs(3600));
    let url = refusing_upstream();
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(1, 1, 0, 1) } }),
        per_request_fee: 0,
    };
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        let bearer = fixture.mint("scrape-dead-lane", &[SERVING_POOL]).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));

        let chat = reqwest::Client::new()
            .post(format!("http://{addr}/v1/chat/completions"))
            .bearer_auth(&bearer)
            .json(&busbar_contract::json::json!({
                "model": SERVING_POOL,
                "messages": [{"role": "user", "content": "ping"}],
            }))
            .send()
            .await
            .expect("the native listener answers the chat call");
        let status = chat.status().as_u16();
        let body = chat.text().await.expect("the chat answer reads");
        assert_ne!(
            status, 200,
            "the refused credential is not a success: {body}"
        );
        retired(&fixture.node).await;

        // The lane gauges are emitted whatever the money gauges' persistence read answers.
        let app = fixture.app.load();
        let _money = busbar_kernel::snapshot::refresh_scrape_gauges(&app).await;
        let families =
            busbar_kernel::snapshot::snapshot().expect("the actual recorder is installed");
        assert_eq!(
            lane_gauge(
                &families,
                busbar_kernel::snapshot::LANE_AVAILABLE,
                SERVING_POOL,
                MODEL
            ),
            0.0,
            "the lane its upstream refused is not available"
        );
        assert_ne!(
            lane_gauge(
                &families,
                busbar_kernel::snapshot::LANE_STATE,
                SERVING_POOL,
                MODEL
            ),
            0.0,
            "the refused lane's breaker is not closed"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// Q40 (1.6.0 Changed): `busbar_lane_state` reads each pool's own breaker cell, so a lane tripped in
/// a pool reads 2 there. One served chat call on [`SERVING_POOL`] whose upstream answered a server
/// error (a transient) trips that pool's cell of the lane: the scrape states 2 for the lane in that
/// pool and 0 for the same lane in [`SECOND_SERVING_POOL`], whose own cell nothing tripped. Run in
/// its own process, so no other case's lane gauges share the recorder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lane_state_gauge_reads_2_in_the_pool_whose_cell_tripped_and_0_beside_it() {
    const CHILD: &str = "BUSBAR_STATS_LANES_GAUGE_CELL_4B1D7E93A6C2";
    const WITNESS: &str = "actual root case the_lane_state_gauge_reads_2_in_the_pool_whose_cell_tripped_and_0_beside_it completed";
    if std::env::var_os(CHILD).is_none() {
        crate::distribution::rig::run_isolated(
            CHILD,
            WITNESS,
            crate::distribution::rig::Isolation {
                thread: "the test runner names its exact test thread",
                spawn: "start the isolated lane-state case",
                timeout: Duration::from_secs(90),
                failed: "the lane-state child failed",
                timed_out: "the lane-state child timed out",
            },
        );
        return;
    }
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    busbar_kernel::snapshot::init_for_test(Duration::from_secs(3600));
    // Never set: every request is answered 500, a transient that benches one pool's cell only.
    let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let url = failing_then_refusing_upstream(std::sync::Arc::clone(&refuse));
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(1, 1, 0, 1) } }),
        per_request_fee: 0,
    };
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        let bearer = fixture
            .mint("lane-state-cell", &[SERVING_POOL, SECOND_SERVING_POOL])
            .await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));

        failed_chat(addr, &bearer, SERVING_POOL).await;
        retired(&fixture.node).await;

        let app = fixture.app.load();
        let _money = busbar_kernel::snapshot::refresh_scrape_gauges(&app).await;
        let families =
            busbar_kernel::snapshot::snapshot().expect("the actual recorder is installed");
        assert_eq!(
            lane_gauge(
                &families,
                busbar_kernel::snapshot::LANE_STATE,
                SERVING_POOL,
                MODEL
            ),
            2.0,
            "the lane tripped in {SERVING_POOL} reads 2 (open) there"
        );
        assert_eq!(
            lane_gauge(
                &families,
                busbar_kernel::snapshot::LANE_STATE,
                SECOND_SERVING_POOL,
                MODEL
            ),
            0.0,
            "the same lane reads 0 (closed) in {SECOND_SERVING_POOL}, whose own cell nothing tripped"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
    println!("{WITNESS}");
}

/// A loopback upstream that fails every request with a server error (500, a transient the
/// breaker benches one pool's cell for) until `refuse` is set, and refuses every request's
/// credential (401, a hard-down that benches every cell of the lane) after.
fn failing_then_refusing_upstream(refuse: std::sync::Arc<std::sync::atomic::AtomicBool>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the loopback upstream");
    let url = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("its address").port()
    );
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let refuse = std::sync::Arc::clone(&refuse);
            std::thread::spawn(move || {
                if crate::test_common::upstream::read_request(&mut conn).is_none() {
                    return;
                }
                if refuse.load(std::sync::atomic::Ordering::SeqCst) {
                    crate::test_common::upstream::respond(
                        &mut conn,
                        401,
                        &r#"{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"}}"#,
                    );
                } else {
                    crate::test_common::upstream::respond(
                        &mut conn,
                        500,
                        &r#"{"error":{"message":"The server had an error","type":"server_error","code":null}}"#,
                    );
                }
            });
        }
    });
    url
}

/// One served chat call on `pool` whose upstream fails: it is not a success.
async fn failed_chat(addr: std::net::SocketAddr, bearer: &str, pool: &str) {
    let chat = reqwest::Client::new()
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(bearer)
        .json(&busbar_contract::json::json!({
            "model": pool,
            "messages": [{"role": "user", "content": "ping"}],
        }))
        .send()
        .await
        .expect("the native listener answers the chat call");
    let status = chat.status().as_u16();
    let body = chat.text().await.expect("the chat answer reads");
    assert_ne!(status, 200, "the failed upstream is not a success: {body}");
}

/// The admin `core/routing` view `pools` (ADMIN-API-1.6 §5.5) row of `pool`'s one member, read
/// as the operator over the served admin listener and keyed back by its field names.
async fn admin_pool_row(
    client: &reqwest::Client,
    admin: std::net::SocketAddr,
    pool: &str,
) -> busbar_contract::json::Value {
    let answer = client
        .get(format!(
            "http://{admin}/api/v1/admin/kinds/core/instances/routing/views/pools?filter=pool:{pool}"
        ))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .expect("the admin view answers");
    let status = answer.status().as_u16();
    let body = answer.bytes().await.expect("the admin view body reads");
    assert_eq!(
        status,
        200,
        "the admin pools view answers: {}",
        String::from_utf8_lossy(&body)
    );
    let view =
        busbar_contract::json::parse_value(&body[..]).expect("the admin view is a JSON document");
    let names: Vec<String> = view["fields"]
        .as_array()
        .unwrap_or_else(|| panic!("the view states its fields: {view}"))
        .iter()
        .map(|f| f["name"].as_str().expect("a field has a name").to_owned())
        .collect();
    let rows = view["rows"]
        .as_array()
        .unwrap_or_else(|| panic!("the view states its rows: {view}"));
    assert_eq!(rows.len(), 1, "pool {pool} has one member row: {view}");
    let mut keyed = busbar_contract::json::Map::new();
    for (name, cell) in names
        .iter()
        .zip(rows[0].as_array().expect("a positional row").iter())
    {
        keyed.insert(name, cell.clone());
    }
    busbar_contract::json::Value::from(keyed)
}

/// The admin pool rows (D228, LANE-HEALTH-FROM-SERVING) read the breaker serving records into,
/// each pool's own cell of its member: a served call whose upstream failed transiently benches
/// that pool's cell and no other pool's; a served call whose upstream refused the credential
/// puts the lane hard-down in every pool, dead, with the sticky cooldown.
///
/// The deployment is served as the product serves it (`native_admin_fixture`): the operator's
/// admin request is admitted by the admin listener's native authority, which a request handed to
/// the router alone never reaches (it answers 503).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_admin_v1_pool_detail_reports_the_per_pool_breaker_cell() {
    use busbar_contract::json;
    const CHILD: &str = "BUSBAR_STATS_LANES_POOL_CELL_7C3E91A2D5B4";
    const WITNESS: &str =
        "actual root case test_admin_v1_pool_detail_reports_the_per_pool_breaker_cell completed";
    if std::env::var_os(CHILD).is_none() {
        crate::distribution::rig::run_isolated(
            CHILD,
            WITNESS,
            crate::distribution::rig::Isolation {
                thread: "the test runner names its exact test thread",
                spawn: "start the isolated actual-root case",
                timeout: Duration::from_secs(90),
                failed: "the actual-root child failed",
                timed_out: "the actual-root child timed out",
            },
        );
        return;
    }
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    busbar_kernel::snapshot::init_for_test(Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_pool_detail_reports_the_per_pool_breaker_cell-actual-store",
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential").expect("write provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the distribution declares its actual linked OpenAI provider dialect");
    let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let url = failing_then_refusing_upstream(std::sync::Arc::clone(&refuse));
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": url,
        }))
        .expect("the actual provider definition parses"),
    )]);
    document["providers"] =
        json::json!({ "test-provider": { "api_key": { "file": upstream_key } } });
    // Input, output and cache writes at 1 micro-unit (1 000 nano-units), cache reads at 0, every
    // other class the linked plane declares explicitly free.
    let rate = crate::distribution::rig::native_admin::the_rest_free(
        busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1_000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1_000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1_000),
        ]),
    );
    document["pools"] = json::json!({
        "models": { "m0": { "provider": "test-provider", "max_concurrent": 4 } },
        SERVING_POOL: { "members": [{ "model": "m0" }] },
        SECOND_SERVING_POOL: { "members": [{ "model": "m0" }] },
        "rate_card": json::to_value(&std::collections::BTreeMap::from([("m0", rate)]))
            .expect("serialize the card"),
        // The plaintext loopback upstream is accepted, or the walk refuses the dial before a
        // byte is sent and the upstream's answer never reaches the breaker.
        "insecure_transport": { "accept": "plaintext", "reason": "loopback failing upstream" },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions),
    )
    .await;
    let served = prepared.serve(app).await;
    let client = reqwest::Client::new();

    let created = client
        .post(format!("http://{}/api/v1/admin/keys", served.addr))
        .bearer_auth("admintok")
        .json(&json::json!({
            "name": "pool-rows",
            "allowed_pools": [SERVING_POOL, SECOND_SERVING_POOL],
        }))
        .send()
        .await
        .expect("the admin surface answers the mint");
    assert_eq!(created.status().as_u16(), 201, "the admin mint answers 201");
    let created = json::parse_value(&created.bytes().await.expect("the mint body reads"))
        .expect("the mint answer is a JSON document");
    let bearer = created["token"]
        .as_str()
        .unwrap_or_else(|| panic!("the mint returns its token once: {created}"))
        .to_owned();

    failed_chat(served.data_addr, &bearer, SERVING_POOL).await;
    retired(served.node()).await;

    let benched = admin_pool_row(&client, served.addr, SERVING_POOL).await;
    assert_eq!(
        benched["usable"], false,
        "the failed pool's OWN cell must report unusable: {benched}"
    );
    assert!(
        benched["cooldown_remaining_seconds"]
            .as_u64()
            .is_some_and(|left| left > 0),
        "the failed pool must report its own cell's cooldown: {benched}"
    );
    assert_eq!(
        benched["dead"], false,
        "a transient failure is no hard-down: {benched}"
    );
    let apart = admin_pool_row(&client, served.addr, SECOND_SERVING_POOL).await;
    assert_eq!(
        apart["usable"], true,
        "an untouched pool's own cell must still be usable, not the any-cell aggregate: {apart}"
    );
    assert_eq!(
        apart["cooldown_remaining_seconds"], 0,
        "an untouched pool must not inherit another pool's cell cooldown: {apart}"
    );

    refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    failed_chat(served.data_addr, &bearer, SECOND_SERVING_POOL).await;
    retired(served.node()).await;

    let sticky = busbar_kernel::config::default_hard_down_cooldown_secs();
    for pool in [SERVING_POOL, SECOND_SERVING_POOL] {
        let row = admin_pool_row(&client, served.addr, pool).await;
        assert_eq!(
            row["usable"], false,
            "a hard-down benches the lane in every pool: {row}"
        );
        assert_eq!(
            row["dead"], true,
            "the lane its upstream refused is dead in every pool: {row}"
        );
        let left = row["cooldown_remaining_seconds"]
            .as_u64()
            .unwrap_or_else(|| panic!("cooldown_remaining_seconds is a number: {row}"));
        assert!(
            (sticky - 5..=sticky).contains(&left),
            "the hard-down's sticky cooldown ({sticky}s, allowing for the wall clock \
             advancing between the refusal and the read); got {left}: {row}"
        );
    }

    served.handle.abort();
    println!("{WITNESS}");
}

/// What [`scripted_upstream`] answers the next request with.
const SCRIPT_FAIL: u8 = 0;
const SCRIPT_ANSWER: u8 = 1;
const SCRIPT_HOLD: u8 = 2;

/// A loopback upstream that answers each request as `script` reads when it arrives: a server
/// error (500, a transient) on [`SCRIPT_FAIL`], the fixture's chat answer on [`SCRIPT_ANSWER`],
/// and on [`SCRIPT_HOLD`] the chat answer held back until `release` is set (`arrived` is set once
/// a held request is in).
fn scripted_upstream(
    script: std::sync::Arc<std::sync::atomic::AtomicU8>,
    arrived: std::sync::Arc<std::sync::atomic::AtomicBool>,
    release: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> String {
    use std::sync::atomic::Ordering::SeqCst;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the loopback upstream");
    let url = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("its address").port()
    );
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let script = std::sync::Arc::clone(&script);
            let arrived = std::sync::Arc::clone(&arrived);
            let release = std::sync::Arc::clone(&release);
            std::thread::spawn(move || {
                if crate::test_common::upstream::read_request(&mut conn).is_none() {
                    return;
                }
                match script.load(SeqCst) {
                    SCRIPT_FAIL => crate::test_common::upstream::respond(
                        &mut conn,
                        500,
                        &r#"{"error":{"message":"The server had an error","type":"server_error","code":null}}"#,
                    ),
                    script => {
                        if script == SCRIPT_HOLD {
                            arrived.store(true, SeqCst);
                            while !release.load(SeqCst) {
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        }
                        crate::test_common::upstream::respond(
                            &mut conn,
                            200,
                            &crate::native_listener_fixture::CHAT_ANSWER,
                        );
                    }
                }
            });
        }
    });
    url
}

/// One served chat call on `set`: its status and body.
async fn served_chat(addr: std::net::SocketAddr, bearer: String, set: &str) -> (u16, String) {
    let chat = reqwest::Client::new()
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(bearer)
        .json(&busbar_contract::json::json!({
            "model": set,
            "messages": [{"role": "user", "content": "ping"}],
        }))
        .send()
        .await
        .expect("the native listener answers the chat call");
    let status = chat.status().as_u16();
    (status, chat.text().await.expect("the chat answer reads"))
}

/// Wait until the admin row of `set`'s member reads usable (its cooldown ran out).
async fn until_usable(client: &reqwest::Client, admin: std::net::SocketAddr, set: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let row = admin_pool_row(client, admin, set).await;
        if row["usable"] == true {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the member's one-second cooldown runs out: {row}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The admin member-set row counts what the served path recorded (STATS-HEALTHSTATE): after
/// failed attempts that trip the member's breaker and one answered attempt, its errors, its one
/// success, its trip and the trip's time; while an attempt is held at the upstream, the slot it
/// takes is in flight and no longer free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_pool_detail_counts_served_attempts() {
    use busbar_contract::json;
    use std::sync::atomic::Ordering::SeqCst;
    const CHILD: &str = "BUSBAR_STATS_LANES_SERVED_ATTEMPTS_4B81D07E2C95";
    const WITNESS: &str = "actual root case admin_pool_detail_counts_served_attempts completed";
    // The member's configured consecutive trip threshold: this many failures in a row trip it.
    const FAILURES: u64 = 2;
    const SLOTS: u64 = 4;
    if std::env::var_os(CHILD).is_none() {
        crate::distribution::rig::run_isolated(
            CHILD,
            WITNESS,
            crate::distribution::rig::Isolation {
                thread: "the test runner names its exact test thread",
                spawn: "start the isolated actual-root case",
                timeout: Duration::from_secs(90),
                failed: "the actual-root child failed",
                timed_out: "the actual-root child timed out",
            },
        );
        return;
    }
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    busbar_kernel::snapshot::init_for_test(Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "admin_pool_detail_counts_served_attempts-actual-store",
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential").expect("write provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the distribution declares its actual linked OpenAI provider dialect");
    let script = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(SCRIPT_FAIL));
    let arrived = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let url = scripted_upstream(
        std::sync::Arc::clone(&script),
        std::sync::Arc::clone(&arrived),
        std::sync::Arc::clone(&release),
    );
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": url,
        }))
        .expect("the actual provider definition parses"),
    )]);
    document["providers"] =
        json::json!({ "test-provider": { "api_key": { "file": upstream_key } } });
    // Input, output and cache writes at 1 micro-unit (1 000 nano-units), cache reads at 0, every
    // other class the linked plane declares explicitly free.
    let rate = crate::distribution::rig::native_admin::the_rest_free(
        busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1_000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1_000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1_000),
        ]),
    );
    document["pools"] = json::json!({
        "models": { "m0": { "provider": "test-provider", "max_concurrent": SLOTS } },
        // One-second cooldowns, and a trip on the FAILURES-th failure in a row.
        SERVING_POOL: {
            "members": [{ "model": "m0" }],
            "breaker": {
                "base_cooldown_secs": 1,
                "max_cooldown_secs": 1,
                "trip": { "mode": "consecutive", "consecutive_n": FAILURES },
            },
        },
        "rate_card": json::to_value(&std::collections::BTreeMap::from([("m0", rate)]))
            .expect("serialize the card"),
        // The plaintext loopback upstream is accepted, or the walk refuses the dial before a
        // byte is sent and the upstream's answer never reaches the breaker.
        "insecure_transport": { "accept": "plaintext", "reason": "loopback scripted upstream" },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions),
    )
    .await;
    let served = prepared.serve(app).await;
    let client = reqwest::Client::new();

    let created = client
        .post(format!("http://{}/api/v1/admin/keys", served.addr))
        .bearer_auth("admintok")
        .json(&json::json!({
            "name": "served-counts",
            "allowed_pools": [SERVING_POOL],
        }))
        .send()
        .await
        .expect("the admin surface answers the mint");
    assert_eq!(created.status().as_u16(), 201, "the admin mint answers 201");
    let created = json::parse_value(&created.bytes().await.expect("the mint body reads"))
        .expect("the mint answer is a JSON document");
    let bearer = created["token"]
        .as_str()
        .unwrap_or_else(|| panic!("the mint returns its token once: {created}"))
        .to_owned();

    // Each failure waits out the cooldown the one before it set, so each reaches the upstream.
    for _ in 0..FAILURES {
        until_usable(&client, served.addr, SERVING_POOL).await;
        failed_chat(served.data_addr, &bearer, SERVING_POOL).await;
        retired(served.node()).await;
    }
    script.store(SCRIPT_ANSWER, SeqCst);
    until_usable(&client, served.addr, SERVING_POOL).await;
    let (status, body) = served_chat(served.data_addr, bearer.clone(), SERVING_POOL).await;
    assert_eq!(status, 200, "the recovered member answers: {body}");
    retired(served.node()).await;

    let row = admin_pool_row(&client, served.addr, SERVING_POOL).await;
    assert!(
        row["err"].as_u64().is_some_and(|err| err >= FAILURES),
        "the row counts every failed served attempt ({FAILURES}): {row}"
    );
    assert_eq!(
        row["ok"].as_u64(),
        Some(1),
        "the row counts the one answered served attempt: {row}"
    );
    assert!(
        row["trip_count"].as_u64().is_some_and(|trips| trips >= 1),
        "the row counts the breaker's trip: {row}"
    );
    assert!(
        row["last_trip_at"].as_u64().is_some_and(|at| at > 0),
        "the row states when the breaker last tripped: {row}"
    );

    // An attempt held at the upstream holds one of the member's slots.
    script.store(SCRIPT_HOLD, SeqCst);
    let held = tokio::spawn(Box::pin(served_chat(
        served.data_addr,
        bearer.clone(),
        SERVING_POOL,
    )));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !arrived.load(SeqCst) {
        assert!(
            std::time::Instant::now() < deadline,
            "the held attempt reaches the upstream"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let row = admin_pool_row(&client, served.addr, SERVING_POOL).await;
    assert!(
        row["inflight"]
            .as_i64()
            .is_some_and(|inflight| inflight > 0),
        "the held attempt is in flight: {row}"
    );
    assert_eq!(
        row["available_concurrency"].as_u64(),
        Some(SLOTS - 1),
        "the held attempt's slot is not free: {row}"
    );
    release.store(true, SeqCst);
    let (status, body) = held.await.expect("the held chat call joins");
    assert_eq!(status, 200, "the released attempt answers: {body}");
    retired(served.node()).await;
    let row = admin_pool_row(&client, served.addr, SERVING_POOL).await;
    assert_eq!(
        row["inflight"].as_i64(),
        Some(0),
        "the released attempt is no longer in flight: {row}"
    );
    assert_eq!(
        row["available_concurrency"].as_u64(),
        Some(SLOTS),
        "the released attempt's slot is free again: {row}"
    );

    served.handle.abort();
    println!("{WITNESS}");
}
