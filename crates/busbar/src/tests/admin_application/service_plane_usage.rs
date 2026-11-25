// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::json::{self, JsonValueTrait};
use busbar_contract::records::VirtualKey;
use busbar_kernel::cost::{CostBasis, PlaneFees};
use busbar_kernel::governance::PLANE_LANE_SEP;

use crate::root::test_plugins as plugins;

const KEY: &str = "vk_plane_fees";
const POOLS_MODEL: &str = "m";
const POOLS_PROVIDER: &str = "priced-chat";
const MICROS_PER_MINOR: i64 = 10_000;

fn isolated() -> bool {
    const CHILD: &str = "BUSBAR_ADMIN_PLANE_USAGE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let name = std::thread::current().name().unwrap().to_string();
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("start the isolated actual admin usage test"),
    );
    let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            use std::io::Read as _;
            let mut output = String::new();
            child
                .0
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut output)
                .unwrap();
            assert!(status.success(), "{name}: {status}: {output}");
            assert!(
                output.contains("1 passed")
                    || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
                "the exact test ran: {output}"
            );
            return false;
        }
        assert!(std::time::Instant::now() < until, "{name} timed out");
        std::thread::park_timeout(std::time::Duration::from_millis(5));
    }
}

struct PlaneKeys {
    pools: &'static str,
    fee: &'static str,
    session: Option<&'static str>,
    free: &'static str,
}

/// The session plane: the installed plane whose declaration counts `per_session`.
fn session_plane() -> &'static str {
    planes()
        .session
        .expect("an actual nonfallback plane that counts per_session")
}

fn planes() -> &'static PlaneKeys {
    static KEYS: std::sync::OnceLock<PlaneKeys> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        crate::dist_root_install::install();
        // The installed plane declarations alone: no linked plane door folds a row in any more.
        let mut rows = busbar_kernel::plane_driver::registry::plane_decls().to_vec();
        rows.sort_by_key(|row| row.key);
        let pools = rows
            .iter()
            .find(|row| row.fallback)
            .expect("an actual fallback plane")
            .key;
        // The fee plane is the one whose declaration counts `per_request` and ledgers `tool_calls`:
        // its `fees:` and `rate_card:` are judged against that declaration (BUSBAR-3118), so it is
        // chosen by what it declares, never by its place in key order.
        let fee = rows
            .iter()
            .find(|row| {
                !row.fallback
                    && row
                        .fee_units
                        .contains(&busbar_kernel::plane_driver::registry::PER_REQUEST)
                    && row
                        .billable_classes
                        .iter()
                        .any(|class| class.class == "tool_calls")
            })
            .expect("an actual nonfallback plane that counts per_request and ledgers tool_calls")
            .key;
        // The session plane is the one whose declaration counts `per_session`: a session fee on any
        // other plane is refused (BUSBAR-3118), so it is chosen by what it declares too. It is
        // required only by the tests that state a session fee ([`session_plane`]): a test that
        // prices no session never needs one.
        let session = rows
            .iter()
            .find(|row| {
                !row.fallback
                    && row
                        .fee_units
                        .contains(&busbar_kernel::plane_driver::registry::PER_SESSION)
            })
            .map(|row| row.key);
        let free = rows
            .iter()
            .find(|row| !row.fallback && row.key != fee)
            .expect("a second actual nonfallback plane")
            .key;
        busbar_kernel::plane_driver::registry::publish_planes(&rows);
        PlaneKeys {
            pools,
            fee,
            session,
            free,
        }
    })
}

/// The prices a test states. ROOT-TERM-CUT (config/card.rs `RateCardFields::of_root` passes fee 0,
/// appbuild builds the cost with flat 0): there is no root flat fee, so every figure is a plane's
/// own, written into that plane's block of the 1.6 document and booted into the Store's rate-card
/// history as the deployment's card.
struct Prices {
    /// The pools plane's `fees.per_request`.
    pools_fee: i64,
    /// The pools plane's `rate_card:` entry for its one model; `None` states no card.
    pools_entry: Option<busbar_kernel::config::RateEntryCfg>,
    /// The fee plane's `fees:`.
    fee: PlaneFees,
    /// The fee plane's `rate_card:` rate for `srv.read`'s `tool_calls`; `None` states no card.
    per_call_micros: Option<u64>,
}

/// The pools plane's lane for its model, as the composed card and the usage rows key it.
fn pools_lane() -> String {
    format!("{}{PLANE_LANE_SEP}{POOLS_MODEL}", planes().pools)
}

/// Write `prices` into the planes' own blocks of `document`: the pools plane's `fees` and card
/// (with its model and provider, [`super::admin_usage_history::complete_usage_fixture`]), the
/// fee plane's `fees` and card under that plane's section key. Hands back the provider catalog
/// the pools card's model resolves against; none when no pools card is stated.
fn priced(
    document: &mut serde_json::Value,
    directory: &std::path::Path,
    prices: &Prices,
) -> Option<std::collections::HashMap<String, busbar_kernel::config::ProviderDef>> {
    // The llm plane's own root term (its D_ROOT_TERM), spelled by the test.
    let pools = "pools";
    let fee = crate::root::boot::axis_test_grammar()
        .section_key_of(planes().fee)
        .to_owned();
    document[pools]["fees"] = serde_json::json!({ "per_request": prices.pools_fee });
    document[fee.as_str()]["fees"] = serde_json::json!({ "per_request": prices.fee.per_request });
    // The fee plane's settings state their format: format 2, its (empty) registrations under
    // `servers`.
    document[fee.as_str()]["format"] = serde_json::json!(2);
    document[fee.as_str()]["servers"] = serde_json::json!({});
    if prices.fee.per_session != 0 {
        // The session fee is the session plane's own: only a plane that declares `per_session`
        // counts it, and the document's other planes refuse it (BUSBAR-3118).
        let session = crate::root::boot::axis_test_grammar()
            .section_key_of(session_plane())
            .to_owned();
        document[session.as_str()]["fees"] =
            serde_json::json!({ "per_session": prices.fee.per_session });
    }
    if let Some(per_call) = prices.per_call_micros {
        // The card is present, so it prices every class the fee plane declares (BUSBAR-3118): the
        // rate of `tool_calls` as stated, every other declared class explicitly free. The rate is
        // read as a document writes it, in micro-units per call (`RateEntryCfg::of` takes
        // nano-units, so it would price the call a thousandth of the stated rate).
        let tool_calls: busbar_kernel::config::RateEntryCfg =
            serde_json::from_value(serde_json::json!({ "units": { "tool_calls": per_call } }))
                .expect("a rate entry");
        let entry = crate::distribution::rig::native_admin::the_rest_free_of_plane(
            planes().fee,
            tool_calls,
        );
        document[fee.as_str()]["rate_card"] = serde_json::json!({
            "srv.read": serde_json::to_value(&entry).expect("a rate entry serializes"),
        });
    }
    let entry = prices.pools_entry.as_ref()?;
    document[pools]["rate_card"] = serde_json::json!({
        (POOLS_MODEL): serde_json::to_value(entry).expect("a rate entry serializes"),
    });
    Some(super::admin_usage_history::complete_usage_fixture(
        document,
        directory,
        &[(POOLS_MODEL, POOLS_PROVIDER)],
    ))
}

/// The deployment priced at `prices` in its document, booted over its money book as a deployment
/// boots: the boot binds the rate-card history over the Store and activates the document's card.
async fn app(
    prices: &Prices,
) -> (
    busbar_kernel::state::App,
    crate::distribution::rig::native_admin::Prepared,
) {
    let (mut document, directory, plugin_config) = staged();
    let providers = priced(&mut document, &directory, prices);
    let mut serving =
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .without_overlay();
    if let Some(providers) = providers {
        serving = serving.providers(providers);
    }
    crate::distribution::rig::native_admin::prepare(serving).await
}

/// The deployment's signed Store staged in a fresh directory, its plugin policy and its unpriced
/// document (the Store, the operator credential, no plane block).
fn staged() -> (
    serde_json::Value,
    std::path::PathBuf,
    busbar_kernel::config::PluginsCfg,
) {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let directory = plugins::scratch(&format!(
        "admin-plane-usage-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let library = std::fs::read(library_path).expect("the actual Store library reads");
    std::fs::write(
        directory.join("store.tar.gz"),
        plugins::signed(&crate::dist_root_install::release_key(), manifest, &library),
    )
    .unwrap();
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(settings.is_object());
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let document = serde_json::json!({
        "providers": {},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": {"chain": [], "admin_auth": [operator]},
        "store": {"module": module, "settings": settings},
        "advanced": {},
    });
    (document, directory, plugin_config)
}

/// The deployment with no rate-card history booted: the test binds it itself ([`read`]).
async fn app_unbooked(
    cost: CostBasis,
) -> (
    busbar_kernel::state::App,
    crate::distribution::rig::native_admin::Prepared,
) {
    let (document, _directory, plugin_config) = staged();
    // Served on the native admin listener, where the operator credential is judged (a plain
    // `axum::serve` of `build_router` has no native admin authority and answers it 401). The
    // test binds the rate-card history itself ([`read`]), as the previous fixture left it unbound.
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .without_overlay()
            .without_book(),
    )
    .await;
    app.cost = Arc::new(cost);
    (app, prepared)
}

#[derive(Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
struct ClassUsage {
    count: u64,
    cost: i64,
}

#[derive(Debug, serde::Deserialize)]
struct BreakdownRead {
    spend_micros: i64,
    #[serde(default)]
    classes: BTreeMap<String, ClassUsage>,
    #[serde(skip)]
    wire: json::Value,
}

#[derive(Debug, serde::Deserialize)]
struct MemberRead {
    #[serde(rename = "provider")]
    upstream: String,
    member: String,
    #[serde(flatten)]
    usage: BreakdownRead,
}

#[derive(Debug, serde::Deserialize)]
struct KeyRead {
    id: String,
    #[serde(flatten)]
    usage: BreakdownRead,
}

impl serde::Serialize for BreakdownRead {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&self.wire, serializer)
    }
}

impl serde::Serialize for MemberRead {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&self.usage.wire, serializer)
    }
}

impl serde::Serialize for KeyRead {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&self.usage.wire, serializer)
    }
}

#[derive(Debug, serde::Deserialize)]
struct UsageRead {
    total: BreakdownRead,
    by_member: Vec<MemberRead>,
    by_key: Vec<KeyRead>,
    rate_card_version: Option<String>,
}

/// Serve, run `record` on the served deployment, and read the admin usage once the served node's
/// money flusher committed every tail handed so far (FX-SWEEP: FX-B8 deleted the no-op metering
/// flush; the read is the one reader over the committed rows).
async fn read(
    app: busbar_kernel::state::App,
    prepared: crate::distribution::rig::native_admin::Prepared,
    bucket: Option<u64>,
    record: impl FnOnce(),
) -> UsageRead {
    // A booted deployment ([`app`]) already keeps its rate-card history in the Store; an unbooked
    // one ([`app_unbooked`]) has the Store bound for it here, with nothing booted into it.
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(prepared.core(), busbar_kernel::door::op_id().counter())
            .expect("the actual Store binds the rate-card history");
        // Bound is not loaded: the boot opens the bound history over the boot card (staged by the
        // App's own limits), and the served limits are confirmed against that open history.
        crate::root::kernel::ROOT_RATE_CARD
            .boot_bound_store()
            .await
            .expect("the bound rate-card history opens over the boot card");
    }
    let served = prepared.serve(app).await;
    record();
    let handed = busbar_kernel::governance::batch::seam::generation();
    let mut attempts = 0;
    while busbar_kernel::governance::batch::seam::committed_before() <= handed {
        attempts += 1;
        assert!(
            attempts < 200,
            "the served node's money flusher commits the handed tails"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let addr = served.addr;
    let query = bucket
        .map(|bucket| format!("?window={bucket}"))
        .unwrap_or_default();
    let response = crate::root::test_plugins::operator_client()
        .get(format!("http://{addr}/api/v1/admin/usage{query}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let bytes = response.bytes().await.unwrap();
    let wire = json::parse_value(&bytes).unwrap();
    drop(served);
    let mut view: UsageRead = json::parse_foreign(&bytes).expect("the actual usage response");
    view.total.wire = wire["total"].clone();
    for (row, wire) in view
        .by_member
        .iter_mut()
        .zip(wire["by_member"].as_array().unwrap())
    {
        row.usage.wire = wire.clone();
    }
    for (row, wire) in view
        .by_key
        .iter_mut()
        .zip(wire["by_key"].as_array().unwrap())
    {
        row.usage.wire = wire.clone();
    }
    view
}

fn key() -> VirtualKey {
    VirtualKey {
        id: KEY.to_string(),
        generation_hash: format!("h:{KEY}"),
        name: "plane-fees".to_string(),
        enabled: true,
        revision: 1,
        ..Default::default()
    }
}

/// The pools plane's fee 5 and the fee plane's 3, no card.
fn prices() -> Prices {
    Prices {
        pools_fee: 5,
        pools_entry: None,
        fee: PlaneFees {
            per_request: 3,
            per_session: 0,
        },
        per_call_micros: None,
    }
}

/// [`prices`]' pools fee with a card: the pools model's tokens and `search_units`, the fee
/// plane's `srv.read` `tool_calls` at `per_call_micros` and its own fees.
fn carded_prices(per_call_micros: u64, per_request: i64, per_session: i64) -> Prices {
    let pools: busbar_kernel::config::RateEntryCfg =
        serde_json::from_value(serde_json::json!({ "units": {
            "search_units": 3, "input": 1, "output": 2, "cache_read": 0, "cache_write": 1,
        } }))
        .expect("a rate entry");
    Prices {
        pools_fee: 5,
        pools_entry: Some(pools),
        fee: PlaneFees {
            per_request,
            per_session,
        },
        per_call_micros: Some(per_call_micros),
    }
}

#[tokio::test]
async fn with_no_history_source_the_read_is_the_previous_release_to_the_byte() {
    if !isolated() {
        return;
    }
    const LANE: &str = "m-priced-chat";
    const PROVIDER: &str = "priced-chat";
    const KEY: &str = "vk_payg";
    let rates = BTreeMap::from([(
        LANE.to_string(),
        busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 10000000000),
            (busbar_contract::test_units::UNIT_OUTPUT, 20000000000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
        ]),
    )]);
    let (app, prepared) =
        app_unbooked(CostBasis::resolve_parts(Some(&rates), 3, &BTreeMap::new())).await;
    assert!(crate::root::kernel::ROOT_RATE_CARD.history().is_none());
    let gov = Arc::clone(app.governance.as_ref().unwrap());
    let now = busbar_kernel::store::now();
    let usage = busbar_contract::billing::TokenUsage {
        input: 11,
        output: 7,
        ..Default::default()
    };
    // This case exercises a deployment with no history source for reads. The native listener
    // still opens its money book normally; only the optional dated-read source is absent.
    let rows = busbar_kernel::preflight::root_rows();
    busbar_kernel::preflight::publish_root_rows(busbar_kernel::preflight::RootInstall {
        rate_epoch: None,
        ..rows
    });
    assert!(busbar_kernel::rate_apply::dated_history().is_none());
    // The three metered calls are made on the served deployment: an unbooked one binds its money
    // book (the tail sink) only when it serves, and its money flusher commits them (FX-SWEEP).
    let view = read(app, prepared, None, || {
        for _ in 0..3 {
            gov.record_metering(KEY, LANE, PROVIDER, Some(&usage), now);
        }
    })
    .await;
    busbar_kernel::preflight::publish_root_rows(rows);
    assert_eq!(
        view.total.spend_micros, 750_090_000,
        "with no history installed the read is the published 1.5.5 figure"
    );
}

#[tokio::test]
async fn an_old_served_entry_prices_both_the_row_and_its_itemized_classes() {
    if !isolated() {
        return;
    }
    const TOOL_SUBJECT: &str = "srv.read";
    const TOOL_CLASS: &str = "tool_calls";
    const CALLS: u64 = 3;
    const OLD_CALL_MICROS: u64 = 70_000;
    const NEW_CALL_MICROS: u64 = 10_000;
    const OLD_REQUEST_MINOR: i64 = 3;
    const NEW_REQUEST_MINOR: i64 = 1;
    let fee_plane = planes().fee;
    let bucket = busbar_kernel::governance::metering_bucket(busbar_kernel::store::now());
    let day = busbar_kernel::governance::METERING_BUCKET_SECS;
    let old_era = (bucket - day) * 1_000;
    let activated = (bucket - day / 2) * 1_000;
    let (_, old_fields) = carded_cost(OLD_CALL_MICROS, OLD_REQUEST_MINOR, 0);
    let (new_cost, new_fields) = carded_cost(NEW_CALL_MICROS, NEW_REQUEST_MINOR, 0);
    let (app, prepared) = app_unbooked(new_cost).await;
    assert!(crate::root::kernel::ROOT_RATE_CARD.history().is_none());
    // The serving history is Store-owned. Stage the dated entries through the native price
    // protocol before boot reads them, rather than appending to the unbound in-memory holder.
    let core = prepared.core();
    seed_price(&core, new_fields.clone(), 0).await;
    let old_seq = seed_price(&core, old_fields, old_era).await;
    let old_version = busbar_kernel::cost::EntryId::of(&old_seq).metering_version();
    seed_price(&core, new_fields, activated).await;
    app.governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .unwrap()
        .ledger()
        .add_metering(&busbar_contract::records::MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: KEY.to_string(),
            bucket,
            lane: TOOL_SUBJECT.to_string(),
            provider: fee_plane.to_string(),
            requests: CALLS,
            billable_requests: CALLS,
            key_group_at_use: String::new(),
            pricing_version: old_version.clone(),
            priced_from_ms: old_era,
            usage_units: BTreeMap::from([(TOOL_CLASS.to_string(), i128::from(CALLS))]),
        })
        .await
        .unwrap();
    // R12-FILED-REQ: the calls' kept `per_request` units, filed on the plane's fee-lane row in the
    // same era (as their admissions' last participants file them): a row's request count is no fee.
    app.governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .unwrap()
        .ledger()
        .add_metering(&busbar_contract::records::MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: KEY.to_string(),
            bucket,
            lane: String::new(),
            provider: fee_plane.to_string(),
            requests: 0,
            billable_requests: 0,
            key_group_at_use: String::new(),
            pricing_version: old_version,
            priced_from_ms: old_era,
            usage_units: BTreeMap::from([(
                busbar_kernel_ledger::cost::PER_REQUEST.to_string(),
                i128::from(CALLS),
            )]),
        })
        .await
        .unwrap();
    let view = read(app, prepared, Some(bucket), || {}).await;
    let call_count = i64::try_from(CALLS).unwrap();
    let class_cost = call_count * i64::try_from(OLD_CALL_MICROS).unwrap();
    let request_cost = call_count * OLD_REQUEST_MINOR * MICROS_PER_MINOR;
    assert_eq!(view.total.spend_micros, class_cost + request_cost);
    assert_eq!(view.total.classes[TOOL_CLASS].cost, class_cost);
    let served = view
        .by_member
        .iter()
        .find(|r| r.member == TOOL_SUBJECT)
        .expect("the served row");
    assert_eq!(served.usage.classes[TOOL_CLASS].cost, class_cost);
    assert_eq!(view.rate_card_version, Some(old_seq.hex()));
}

async fn serve(pool_calls: usize, plane: &str, calls: usize) -> (i64, i64) {
    let (app, prepared) = app(&prices()).await;
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store opened governance");
    gov.core_store_handle()
        .expect("actual admitted CoreStore")
        .identity()
        .put_key(&key())
        .await
        .unwrap();
    let now = busbar_kernel::store::now();
    let pools_lane = pools_lane();
    // R12-FILED-REQ: each call keeps the fee units its admission charged, filed once on its plane's
    // fee lane as a served unit's last participant files them; its metered request is no fee.
    for _ in 0..pool_calls {
        let grant = gov
            .try_admit(&app.cost, &key(), &pools_lane, now)
            .expect("a pools call");
        gov.record_kept_fee_units(&key(), &grant, now);
        gov.record_metering(KEY, &pools_lane, POOLS_PROVIDER, None, now);
    }
    for _ in 0..calls {
        let pool = format!("{plane}{PLANE_LANE_SEP}srv.read");
        let grant = gov
            .try_admit(&app.cost, &key(), &pool, now)
            .expect("a plane call");
        gov.record_kept_fee_units(&key(), &grant, now);
        gov.record_metering(KEY, "srv.read", plane, None, now);
    }
    let book = gov
        .usage_for_async(&app.cost, KEY, now)
        .await
        .unwrap()
        .expect("the key's usage")
        .spend_cents;
    let view = read(app, prepared, None, || {}).await;
    (book, view.total.spend_micros)
}

async fn seed_price(
    core: &busbar_kernel::persistence::facade::CoreStore,
    card: busbar_kernel::config::rate_card::RateCardFields,
    at: u64,
) -> busbar_kernel::cost::EntryKey {
    use busbar_kernel::governance::persistence::prices::{
        Activation, EntryAuthor, Outcome, StoredEntry,
    };
    let prices = core.prices();
    let snapshot = prices.snapshot().await.unwrap();
    let opening = snapshot.entries.is_empty();
    let writer = busbar_kernel::door::op_id().counter();
    let key = busbar_kernel::cost::EntryKey::new(
        at,
        writer.to_be_bytes(),
        u32::try_from(snapshot.entries.len()).unwrap(),
    );
    let effective_from = if opening { 0 } else { at };
    let mut prepare = prices
        .prepare(
            StoredEntry {
                key,
                effective_from,
                effective_until: None,
                appended_at: at,
                author: if opening {
                    EntryAuthor::Opening {}
                } else {
                    EntryAuthor::Change
                },
                actor: "admin usage fixture".into(),
                base: snapshot.head,
                writer,
                set_fields: Vec::new(),
                rate_card: card,
                correction: None,
            },
            true,
        )
        .await
        .unwrap();
    assert_eq!(prices.submit(&mut prepare).await.unwrap(), Outcome::Applied);
    let mut authorize = prices
        .authorize_activation(key, Activation { effective_from })
        .await
        .unwrap();
    assert_eq!(
        prices.submit(&mut authorize).await.unwrap(),
        Outcome::Applied
    );
    let mut activate = prices.activate(key).await.unwrap();
    assert_eq!(
        prices.submit(&mut activate).await.unwrap(),
        Outcome::Applied
    );
    key
}

fn carded_cost(
    per_call_micros: u64,
    per_request: i64,
    per_session: i64,
) -> (
    busbar_kernel::cost::CostBasis,
    busbar_kernel::config::rate_card::RateCardFields,
) {
    let fee_plane = planes().fee;

    let entry = |units: &[(&str, u64)]| -> busbar_kernel::config::RateEntryCfg {
        let units: serde_json::Map<String, serde_json::Value> = units
            .iter()
            .map(|(c, r)| (c.to_string(), serde_json::json!(r)))
            .collect();
        serde_json::from_value(serde_json::json!({ "units": units })).expect("a rate entry")
    };
    let pools = entry(&[
        ("search_units", 3),
        ("input", 1),
        ("output", 2),
        ("cache_read", 0),
        ("cache_write", 1),
    ]);
    let card = std::collections::BTreeMap::from([
        (POOLS_MODEL.to_string(), pools),
        (PLANE_LANE_SEP.to_string(), Default::default()),
        (format!("{fee_plane}{PLANE_LANE_SEP}"), Default::default()),
        (
            format!("{fee_plane}{PLANE_LANE_SEP}srv.read"),
            entry(&[("tool_calls", per_call_micros)]),
        ),
    ]);
    let mut fees = busbar_kernel::config::PlaneFeesMap::from([(
        fee_plane.to_string(),
        PlaneFees {
            per_request,
            per_session: 0,
        },
    )]);
    if per_session != 0 {
        // The session fee is the session plane's own (the plane that declares `per_session`).
        fees.entry(session_plane().to_string())
            .or_insert(PlaneFees {
                per_request: 0,
                per_session: 0,
            })
            .per_session = per_session;
    }
    let cost = busbar_kernel::cost::CostBasis::resolve_parts(
        Some(&card),
        5,
        &std::collections::BTreeMap::new(),
    )
    .with_plane_fees(&fees);
    let fields =
        busbar_kernel::config::rate_card::RateCardFields::from_composed(Some(&card), 5, fees);
    (cost, fields)
}

enum Call {
    Tokens { input: u64, output: u64 },
    Rerank { search_units: u64 },
    Session,
    Tool,
}

async fn serve_calls(prices: fn() -> Prices, calls: &[Call]) -> (i64, i64) {
    let (book, view) = serve_calls_view(prices, calls).await;
    (book, view.total.spend_micros)
}

async fn serve_calls_view(prices: fn() -> Prices, calls: &[Call]) -> (i64, UsageRead) {
    use busbar_kernel::cost::{plane_fee_lane, PER_SESSION};
    let fee_plane = planes().fee;
    let (app, prepared) = app(&prices()).await;
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store opened governance");
    gov.core_store_handle()
        .expect("actual admitted CoreStore")
        .identity()
        .put_key(&key())
        .await
        .unwrap();
    // The booted deployment's own cost: the document's card, as the served units price at it.
    let cost = Arc::clone(&app.cost);
    let now = busbar_kernel::store::now();
    let key = key();
    let units = |pairs: &[(&str, u64)]| -> BTreeMap<String, u64> {
        pairs.iter().map(|(c, n)| (c.to_string(), *n)).collect()
    };
    let tool_lane = format!("{fee_plane}{PLANE_LANE_SEP}srv.read");
    // A pools unit is the pools plane's: its lane is that plane's, and its classes (its tokens
    // among them) are metered on that lane's row, which its request count rides.
    let pools_lane = pools_lane();
    // R12-FILED-REQ: an admitted call keeps the fee units its admission charged, filed once on its
    // plane's fee lane as a served unit's last participant files them; its metered request is no
    // fee.
    let admit = |lane: &str| {
        let grant = gov
            .try_admit(&cost, &key, lane, now)
            .expect("an unbudgeted call is admitted");
        gov.record_kept_fee_units(&key, &grant, now);
    };
    for call in calls {
        match call {
            Call::Tokens { input, output } => {
                admit(&pools_lane);
                gov.record_usage_served(
                    &cost,
                    &key,
                    "",
                    &pools_lane,
                    Some(POOLS_PROVIDER),
                    &units(&[("input", *input), ("output", *output)]),
                    now,
                );
                gov.record_metering(KEY, &pools_lane, POOLS_PROVIDER, None, now);
            }
            Call::Rerank { search_units } => {
                admit(&pools_lane);
                gov.record_usage_served(
                    &cost,
                    &key,
                    "",
                    &pools_lane,
                    Some(POOLS_PROVIDER),
                    &units(&[("search_units", *search_units)]),
                    now,
                );
                gov.record_metering(KEY, &pools_lane, POOLS_PROVIDER, None, now);
            }
            Call::Session => {
                gov.record_usage(
                    &cost,
                    &key,
                    "sessions",
                    &plane_fee_lane(session_plane()),
                    &units(&[(PER_SESSION, 1)]),
                    now,
                );
            }
            Call::Tool => {
                admit(&tool_lane);
                gov.record_metering(KEY, "srv.read", fee_plane, None, now);
                gov.record_usage(
                    &cost,
                    &key,
                    "srv.read",
                    &tool_lane,
                    &units(&[("tool_calls", 1)]),
                    now,
                );
            }
        }
    }

    let book = gov
        .usage_for_async(&cost, KEY, now)
        .await
        .unwrap()
        .expect("the key's usage")
        .spend_cents;
    let view = read(app, prepared, None, || {}).await;
    (book, view)
}

#[tokio::test]
async fn a_planes_rows_price_at_its_own_fee_and_admin_usage_agrees_with_the_budget_book() {
    if !isolated() {
        return;
    }

    let fee_plane = planes().fee;

    let (book, admin) = serve(2, fee_plane, 3).await;
    assert_eq!(book, 19, "the budget book: 2 pools × 5 + 3 tools × 3");
    assert_eq!(
        admin,
        19 * MICROS_PER_MINOR,
        "/admin/usage prices the tools rows at tools.fees.per_request, not the flat fee \
             (before: 25), and agrees with the budget book"
    );
    assert_eq!(admin, book * MICROS_PER_MINOR);
}

#[tokio::test]
async fn a_plane_without_fees_reads_zero_fee_on_admin_usage() {
    if !isolated() {
        return;
    }

    let free_plane = planes().free;

    let (book, admin) = serve(0, free_plane, 4).await;
    assert_eq!(book, 0, "the budget book: a fee-less plane bills no fee");
    assert_eq!(
        admin, 0,
        "/admin/usage: 4 calls on a fee-less plane (before: 20)"
    );
}

#[tokio::test]
async fn a_pools_row_keeps_the_flat_fee() {
    if !isolated() {
        return;
    }

    let fee_plane = planes().fee;
    let pools_plane = planes().pools;

    let (book, admin) = serve(2, pools_plane, 0).await;
    assert_eq!((book, admin), (10, 10 * MICROS_PER_MINOR));
    assert_eq!(
        busbar_core_admin::v1::service::row_lane(POOLS_MODEL, pools_plane),
        format!("{pools_plane}{PLANE_LANE_SEP}{POOLS_MODEL}"),
        "a row metered under the fallback plane's key is that plane's lane, as the writer laned it"
    );
    assert_eq!(
        busbar_core_admin::v1::service::row_lane(POOLS_MODEL, POOLS_PROVIDER),
        POOLS_MODEL
    );
    assert_eq!(
        busbar_core_admin::v1::service::row_lane("srv.read", fee_plane),
        format!("{fee_plane}{PLANE_LANE_SEP}srv.read")
    );
}

#[tokio::test]
async fn two_sessions_price_their_session_fee_on_admin_usage() {
    if !isolated() {
        return;
    }

    let (book, admin) = serve_calls(
        || carded_prices(70_000, 0, 40),
        &[Call::Session, Call::Session],
    )
    .await;
    assert_eq!(book, 80, "the budget book: 2 sessions × 40");
    assert_eq!(
        admin,
        80 * MICROS_PER_MINOR,
        "/admin/usage agrees (before: 0)"
    );
}

#[tokio::test]
async fn a_planes_ledgered_class_prices_on_admin_usage() {
    if !isolated() {
        return;
    }

    let calls = [Call::Tool, Call::Tool, Call::Tool];
    let (book, admin) = serve_calls(|| carded_prices(70_000, 3, 0), &calls).await;
    assert_eq!(book, 30, "the budget book: 3 × fee 3 + 3 × tool_calls 7");
    assert_eq!(
        admin,
        30 * MICROS_PER_MINOR,
        "/admin/usage agrees (before: 9)"
    );
}

#[tokio::test]
async fn a_planes_class_rides_its_usage_row_with_its_count_and_its_cost() {
    if !isolated() {
        return;
    }

    let fee_plane = planes().fee;

    let calls = [Call::Tool, Call::Tool, Call::Tool];
    let (_, view) = serve_calls_view(|| carded_prices(70_000, 3, 0), &calls).await;
    let want = std::collections::BTreeMap::from([(
        "tool_calls".to_string(),
        ClassUsage {
            count: 3,
            cost: 21 * MICROS_PER_MINOR,
        },
    )]);
    // R12-FILED-REQ: the plane's served row (member `srv.read`) carries its class; the fee units the
    // three admissions kept (`try_admit` charges every unit: `per_request` at 3, `per_session` at
    // 0) ride the plane's fee-lane row (member "").
    let row = view
        .by_member
        .iter()
        .find(|r| r.upstream == fee_plane && r.member == "srv.read")
        .expect("the plane's row");
    assert_eq!(row.usage.classes, want, "the row carries its class");
    let fee = |cost| ClassUsage { count: 3, cost };
    let fees = std::collections::BTreeMap::from([
        (
            busbar_kernel_ledger::cost::PER_REQUEST.to_string(),
            fee(9 * MICROS_PER_MINOR),
        ),
        (busbar_kernel_ledger::cost::PER_SESSION.to_string(), fee(0)),
    ]);
    let fee_row = view
        .by_member
        .iter()
        .find(|r| r.upstream == fee_plane && r.member.is_empty())
        .expect("the plane's fee-lane row");
    assert_eq!(
        fee_row.usage.classes, fees,
        "the fee-lane row carries the kept fee units"
    );
    let total = std::collections::BTreeMap::from([
        (
            "tool_calls".to_string(),
            ClassUsage {
                count: 3,
                cost: 21 * MICROS_PER_MINOR,
            },
        ),
        (
            busbar_kernel_ledger::cost::PER_REQUEST.to_string(),
            fee(9 * MICROS_PER_MINOR),
        ),
        (busbar_kernel_ledger::cost::PER_SESSION.to_string(), fee(0)),
    ]);
    assert_eq!(view.total.classes, total, "the total sums them");
    assert_eq!(
        view.total.spend_micros,
        30 * MICROS_PER_MINOR,
        "the class's cost is part of spend_micros, not added to it"
    );
    let wire = json::to_value(row).expect("the row serializes");
    assert_eq!(
        wire["classes"]["tool_calls"],
        json::json!({"count": 3, "cost": 21 * MICROS_PER_MINOR}),
        "the wire shape: classes keyed by class name, each {{count, cost}}"
    );
}

#[tokio::test]
async fn a_token_only_row_serves_its_tokens_as_classes() {
    if !isolated() {
        return;
    }

    let t = Call::Tokens {
        input: 1_000_000,
        output: 500_000,
    };
    let (_, view) = serve_calls_view(|| carded_prices(70_000, 3, 0), &[t]).await;
    // R12-FILED-REQ: the pools row is its model's; the fee units its admission kept (`try_admit`
    // charges every unit) ride the pools plane's fee-lane row (member ""), so the total also counts
    // them.
    let row = view
        .by_member
        .iter()
        .find(|r| r.member == POOLS_MODEL)
        .expect("the pools row");
    let counts = |classes: &BTreeMap<String, ClassUsage>| {
        classes
            .iter()
            .map(|(class, usage)| (class.clone(), usage.count))
            .collect::<BTreeMap<_, _>>()
    };
    let want = BTreeMap::from([
        ("input".to_string(), 1_000_000),
        ("output".to_string(), 500_000),
    ]);
    assert_eq!(
        counts(&row.usage.classes),
        want,
        "the row's token counts are its classes"
    );
    let mut total = want.clone();
    total.insert(busbar_kernel_ledger::cost::PER_REQUEST.to_string(), 1);
    total.insert(busbar_kernel_ledger::cost::PER_SESSION.to_string(), 1);
    assert_eq!(
        counts(&view.total.classes),
        total,
        "the total sums them, beside the kept fee units"
    );
    for wire in [
        json::to_value(row).expect("the row serializes"),
        json::to_value(&view.total).expect("the total serializes"),
    ] {
        for field in [
            "tokens_input",
            "tokens_output",
            "tokens_cache_read",
            "tokens_cache_creation",
        ] {
            assert!(
                wire.get(field).is_none(),
                "no core token field `{field}` on the wire: {wire}"
            );
        }
    }
}

#[tokio::test]
async fn a_pools_open_class_prices_on_admin_usage() {
    if !isolated() {
        return;
    }

    let calls = [
        Call::Rerank {
            search_units: 1_000_000,
        },
        Call::Rerank {
            search_units: 1_000_000,
        },
    ];
    let (book, admin) = serve_calls(|| carded_prices(70_000, 3, 0), &calls).await;
    assert_eq!(book, 610, "the budget book: 2 × 5 + 6,000,000 micro-units");
    assert_eq!(
        admin,
        610 * MICROS_PER_MINOR,
        "/admin/usage agrees (before: 10)"
    );
}

#[tokio::test]
async fn a_pools_open_class_is_priced_and_itemized_on_every_usage_read() {
    if !isolated() {
        return;
    }

    let calls = [
        Call::Rerank {
            search_units: 1_000_000,
        },
        Call::Rerank {
            search_units: 1_000_000,
        },
    ];
    let (_, view) = serve_calls_view(|| carded_prices(70_000, 3, 0), &calls).await;
    assert_eq!(view.total.spend_micros, 610 * MICROS_PER_MINOR);
    assert_eq!(
        view.by_member
            .iter()
            .map(|r| r.usage.spend_micros)
            .sum::<i64>(),
        610 * MICROS_PER_MINOR,
        "the model rows still price the open class"
    );
    // R12-FILED-REQ: the two kept fee units ride the pools plane's fee-lane row (member ""), priced
    // at the pools fee, 5 each; the model rows carry the open class.
    let fee_row = view
        .by_member
        .iter()
        .find(|r| r.member.is_empty())
        .expect("the pools plane's fee-lane row");
    assert_eq!(
        fee_row.usage.spend_micros,
        10 * MICROS_PER_MINOR,
        "the two kept per_request units at the pools fee"
    );
    let mut wires = vec![(
        "total".to_string(),
        json::to_value(&view.total).expect("the total serializes"),
    )];
    for r in view.by_member.iter().filter(|r| !r.member.is_empty()) {
        wires.push((
            format!("member row {}/{}", r.member, r.upstream),
            json::to_value(r).expect("the row serializes"),
        ));
    }
    for r in &view.by_key {
        wires.push((
            format!("key row {}", r.id),
            json::to_value(r).expect("the key row serializes"),
        ));
    }
    assert!(
        wires.len() >= 3,
        "a total, a model row and a key row: {wires:?}"
    );
    for (what, wire) in wires {
        assert_eq!(
            wire["classes"]["search_units"]["count"],
            json::json!(2_000_000),
            "the {what} includes every open class: {wire}"
        );
        assert_eq!(
            wire["classes"]["search_units"]["cost"],
            json::json!(600 * MICROS_PER_MINOR),
            "the {what} itemizes the class price separately from request fees: {wire}"
        );
    }
}

#[tokio::test]
async fn pools_only_token_traffic_is_unchanged() {
    if !isolated() {
        return;
    }

    let t = || Call::Tokens {
        input: 1_000_000,
        output: 500_000,
    };
    let (book, admin) = serve_calls(|| carded_prices(70_000, 3, 0), &[t(), t()]).await;
    assert_eq!(book, 410);
    assert_eq!(admin, 410 * MICROS_PER_MINOR);
}

mod dated_pricing {
    use super::{PlaneFees, MICROS_PER_MINOR, PLANE_LANE_SEP, POOLS_MODEL};
    const FEE_PLANE: &str = "tp";
    const FREE_PLANE: &str = "np";
    fn cost() -> busbar_kernel::cost::CostBasis {
        let fees = busbar_kernel::config::PlaneFeesMap::from([(
            FEE_PLANE.to_string(),
            PlaneFees {
                per_request: 3,
                per_session: 0,
            },
        )]);
        busbar_kernel::cost::CostBasis::resolve_parts(None, 5, &std::collections::BTreeMap::new())
            .with_plane_fees(&fees)
    }
    fn carded_cost(
        per_call_micros: u64,
        per_request: i64,
        per_session: i64,
    ) -> busbar_kernel::cost::CostBasis {
        let entry = |units: &[(&str, u64)]| -> busbar_kernel::config::RateEntryCfg {
            let units: serde_json::Map<String, serde_json::Value> = units
                .iter()
                .map(|(c, r)| (c.to_string(), serde_json::json!(r)))
                .collect();
            serde_json::from_value(serde_json::json!({ "units": units })).expect("a rate entry")
        };
        let pools = entry(&[
            ("search_units", 3),
            ("input", 1),
            ("output", 2),
            ("cache_read", 0),
            ("cache_write", 1),
        ]);
        let card = std::collections::BTreeMap::from([
            (POOLS_MODEL.to_string(), pools),
            (PLANE_LANE_SEP.to_string(), Default::default()),
            (format!("{FEE_PLANE}{PLANE_LANE_SEP}"), Default::default()),
            (
                format!("{FEE_PLANE}{PLANE_LANE_SEP}srv.read"),
                entry(&[("tool_calls", per_call_micros)]),
            ),
        ]);
        let fees = busbar_kernel::config::PlaneFeesMap::from([(
            FEE_PLANE.to_string(),
            PlaneFees {
                per_request,
                per_session,
            },
        )]);
        busbar_kernel::cost::CostBasis::resolve_parts(
            Some(&card),
            5,
            &std::collections::BTreeMap::new(),
        )
        .with_plane_fees(&fees)
    }

    #[test]
    fn the_dated_read_prices_a_planes_row_at_its_own_fee() {
        use busbar_core_admin::v1::contract::UsageBreakdown;
        let cost = cost();
        let history = busbar_kernel::cost::History::opening(cost.rate_card().clone(), 0);
        let view = history.current();
        let (_, card) = view.rate_card_at(0).expect("the opening card");
        let price = |lane: &str, requests: u64| {
            let b = UsageBreakdown {
                requests,
                ..Default::default()
            };
            busbar_core_admin::v1::service::derive_spend_micros_row_at_rate_card(
                &view, 0, card, &cost, lane, &b,
            )
            .expect("priced")
        };
        let tools = format!("{FEE_PLANE}{PLANE_LANE_SEP}srv.read");
        let free = format!("{FREE_PLANE}{PLANE_LANE_SEP}srv.read");
        // R12-FILED-REQ: a plane row's request count is no fee; the plane's fee lane prices the
        // `per_request` units its admissions kept, at its own fee.
        assert_eq!(
            price(&tools, 3),
            0,
            "3 metered requests on the tools row are no fee"
        );
        let fee_lane = format!("{FEE_PLANE}{PLANE_LANE_SEP}");
        let kept = std::collections::BTreeMap::from([(
            busbar_kernel_ledger::cost::PER_REQUEST.to_string(),
            3u64,
        )]);
        let none = UsageBreakdown::default();
        assert_eq!(
            busbar_core_admin::v1::service::derive_spend_micros_row_classes_at_rate_card(
                &view, 0, card, &cost, &fee_lane, &none, &kept,
            )
            .expect("priced"),
            9 * MICROS_PER_MINOR,
            "3 kept per_request × tools fee 3"
        );
        assert_eq!(
            price(POOLS_MODEL, 2),
            10 * MICROS_PER_MINOR,
            "2 × flat fee 5"
        );
        assert_eq!(price(&free, 4), 0, "a fee-less plane bills no fee");
        assert_eq!(
            busbar_core_admin::v1::service::derive_spend_micros_row(
                &cost,
                &tools,
                &UsageBreakdown {
                    requests: 3,
                    ..Default::default()
                }
            )
            .expect("priced"),
            0,
            "the no-history fallback agrees: a request count is no fee"
        );
        assert_eq!(
            busbar_core_admin::v1::service::derive_spend_micros_row_classes(
                &cost, &fee_lane, &none, &kept,
            )
            .expect("priced"),
            9 * MICROS_PER_MINOR,
            "the no-history fallback agrees on the kept fee units"
        );
    }

    #[test]
    fn the_dated_read_prices_a_rows_classes_as_the_fallback_does() {
        use busbar_core_admin::v1::contract::UsageBreakdown;
        use busbar_kernel::cost::PER_SESSION;
        let cost = carded_cost(70_000, 3, 40);
        let history = busbar_kernel::cost::History::opening(cost.rate_card().clone(), 0);
        let view = history.current();
        let (_, card) = view.rate_card_at(0).expect("the opening card");
        let classes = |pairs: &[(&str, u64)]| -> std::collections::BTreeMap<String, u64> {
            pairs.iter().map(|(c, n)| (c.to_string(), *n)).collect()
        };
        let fee_row = format!("{FEE_PLANE}{PLANE_LANE_SEP}");
        let tool_row = format!("{FEE_PLANE}{PLANE_LANE_SEP}srv.read");
        for (lane, requests, units, minor) in [
            // R12-FILED-REQ: the fee row prices its kept fee units (2 × 40 + 3 × 3); the tool row's
            // 3 requests are no fee (3 × tool_calls 7).
            (
                fee_row.as_str(),
                0,
                classes(&[
                    (PER_SESSION, 2),
                    (busbar_kernel_ledger::cost::PER_REQUEST, 3),
                ]),
                89,
            ),
            (tool_row.as_str(), 3, classes(&[("tool_calls", 3)]), 21),
            (POOLS_MODEL, 1, classes(&[("search_units", 1_000_000)]), 305),
        ] {
            let b = UsageBreakdown {
                requests,
                ..Default::default()
            };
            let dated =
                busbar_core_admin::v1::service::derive_spend_micros_row_classes_at_rate_card(
                    &view, 0, card, &cost, lane, &b, &units,
                )
                .expect("priced");
            let fallback = busbar_core_admin::v1::service::derive_spend_micros_row_classes(
                &cost, lane, &b, &units,
            )
            .expect("priced");
            assert_eq!(
                (dated, fallback),
                (minor * MICROS_PER_MINOR, minor * MICROS_PER_MINOR)
            );
        }
    }
}

#[tokio::test]
async fn mixed_traffic_agrees_with_the_budget_book() {
    if !isolated() {
        return;
    }

    let calls = [
        Call::Tokens {
            input: 1_000_000,
            output: 500_000,
        },
        Call::Rerank {
            search_units: 1_000_000,
        },
        Call::Session,
        Call::Tool,
        Call::Tool,
    ];
    let (book, admin) = serve_calls(|| carded_prices(70_000, 3, 40), &calls).await;
    assert_eq!(book, 200 + 5 + 300 + 5 + 40 + 2 * (3 + 7));
    assert_eq!(admin, book * MICROS_PER_MINOR);
}
