// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_contract::json::{self, JsonValueTrait};
use busbar_kernel::cost::{
    self as ledger_cost, Author, History, LedgerEntry, PriceEntryDraft, RateCard,
};
use std::collections::BTreeMap;

const LANE: &str = "m-priced-chat";
const PROVIDER: &str = "priced-chat";
const KEY: &str = "vk_auditor";
const GROUP: &str = "cross-usage-day";

const TOKENS: u64 = 1_000;
const DAY: u64 = busbar_kernel::governance::METERING_BUCKET_SECS;

const RATE_EARNED: f64 = 27.0;

const RATE_CURRENT: f64 = 12.0;

/// A micro-unit per-token rate as the exact nano-units the card holds.
fn nanos(micro_per_token: f64) -> u64 {
    (micro_per_token * 1000.0).round() as u64
}

fn card(micro_per_token: f64) -> RateCard {
    RateCard::from_config(
        Some([(
            LANE,
            [
                (
                    busbar_contract::test_units::UNIT_INPUT,
                    Some(nanos(micro_per_token)),
                ),
                (busbar_contract::test_units::UNIT_OUTPUT, Some(0)),
                (busbar_contract::test_units::UNIT_CACHE_READ, Some(0)),
                (busbar_contract::test_units::UNIT_CACHE_WRITE, Some(0)),
            ],
        )]),
        0,
    )
}

fn enforcement_groups() -> BTreeMap<String, busbar_kernel::config::GroupCfg> {
    // The `tokens` limit is parsed here, before the application admits its plane images: the
    // fixture plane declares the name for this parse; the served plane declares its own sum.
    busbar_kernel::governance::units::install_fixture_plane_units();
    json::from_value(&json::json!({
        (GROUP): {"limits": [{"tokens": u64::MAX, "per": "day"}]}
    }))
    .expect("the actual day enforcement group parses")
}

fn current_cost() -> busbar_kernel::cost::CostBasis {
    // ROOT-TERM-CUT: the lane is the plane's own, keyed as the served path keys it.
    let rates = std::collections::BTreeMap::from([(
        super::admin_usage_history::llm_lane(LANE),
        super::admin_usage_history::token_entry(nanos(RATE_CURRENT), 0, 0, 0),
    )]);
    busbar_kernel::cost::CostBasis::resolve_parts(Some(&rates), 0, &enforcement_groups())
}

fn history(edit_ms: u64) -> History {
    let mut history = History::opening(card(RATE_EARNED), 0);
    history.append(PriceEntryDraft {
        effective_from: edit_ms,
        effective_until: None,
        rate_card: card(RATE_CURRENT),
        appended_at: edit_ms,
        author: Author::Config { policy_epoch: 1 },
    });
    history
}

fn enforcement_key() -> busbar_contract::records::VirtualKey {
    busbar_contract::records::VirtualKey {
        id: KEY.to_string(),
        generation_hash: format!("h:{KEY}"),
        group: Some(GROUP.into()),
        enabled: true,
        ..Default::default()
    }
}

fn one_function_slice(bucket: u64, edit_ms: u64) -> Vec<LedgerEntry> {
    [bucket.saturating_mul(1_000), edit_ms]
        .into_iter()
        .map(|arrived_ms| {
            LedgerEntry::new(LANE, arrived_ms)
                .with_whole(busbar_contract::test_units::UNIT_INPUT, TOKENS)
        })
        .collect()
}

const MICROS_PER_CENT: i64 = 10_000;

fn row(label: &str, figure: impl std::fmt::Display) {
    eprintln!("  {label:<56} {figure:>18}");
}

#[tokio::test]
async fn one_recorded_usage_is_one_number_on_every_surface() {
    const CHILD: &str = "BUSBAR_SERVICE_CROSS_USAGE_CHILD";
    const WITNESS: &str = "actual cross surface usage assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    let now = busbar_kernel::store::now();
    let bucket = busbar_kernel::governance::metering_bucket(now) - DAY;

    let edit_ms = bucket.saturating_add(DAY / 2).saturating_mul(1_000);

    let hist = history(edit_ms);
    let cost = current_cost();

    let one = ledger_cost::price_ledger(&one_function_slice(bucket, edit_ms), &hist)
        .expect("both postings are priced by the card in force at their own instant");
    let one_micros = i64::try_from(one.micros()).expect("the figure fits");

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
        "admin-service-cross-usage-{}",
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
        "pools": {"rate_card": BTreeMap::from([(LANE, super::admin_usage_history::token_entry(
            nanos(RATE_EARNED), 0, 0, nanos(RATE_EARNED),
        ))])},
        "groups": enforcement_groups(),
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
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
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .providers(provider_defs),
    )
    .await;
    // Complete boot before rebuilding: the serving rules own the native candidate factory,
    // and the configuration transaction reserves the next generation over the same Store.
    let served = prepared.serve(app).await;
    let app = served
        .publish_document(
            |document| {
                document["pools"]["rate_card"][LANE]["units"]["input"] =
                    json::json!(RATE_CURRENT.to_string());
                document["pools"]["rate_card"][LANE]["units"]["cache_write"] =
                    json::json!(RATE_CURRENT.to_string());
            },
            |_| {},
        )
        .await;
    // ROOT-TERM-CUT: the card is the plane's own, so the amendment states the plane's card.
    let historical = busbar_kernel::config::rate_card::RateCardFields {
        plane_rate_cards: BTreeMap::from([(
            super::admin_usage_history::LLM.to_string(),
            BTreeMap::from([(
                LANE.to_string(),
                super::admin_usage_history::token_entry(
                    nanos(RATE_CURRENT),
                    0,
                    0,
                    nanos(RATE_CURRENT),
                ),
            )]),
        )]),
        ..Default::default()
    };
    crate::root::kernel::ROOT_RATE_CARD
        .rate_card_store()
        .expect("the actual Store-backed rate history is loaded")
        .amend(
            edit_ms,
            (bucket + DAY) * 1_000,
            historical,
            [7u8; 32],
            "cross-surface historical posting",
        )
        .await
        .expect("the actual Store confirms the historical rate window");
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store opened governance")
        .clone();
    let store = gov.core_store_handle().expect("actual admitted CoreStore");
    store
        .identity()
        .put_key(&enforcement_key())
        .await
        .expect("the actual Store retains the key needed for hydration");
    for priced_from_ms in [0, edit_ms] {
        store
            .ledger()
            .add_metering(&busbar_contract::records::MeteringDelta {
                pricing: None,
                scale: 0,
                usage_units: BTreeMap::from([("input".to_string(), i128::from(TOKENS))]),
                key_id: KEY.into(),
                bucket,
                lane: super::admin_usage_history::llm_lane(LANE),
                provider: PROVIDER.into(),
                requests: 1,
                billable_requests: 1,
                key_group_at_use: String::new(),
                pricing_version: String::new(),
                priced_from_ms,
            })
            .await
            .expect("the actual Store retains the metering delta");
    }
    gov.refresh_async().await.expect("the actual keys refresh");

    let key = enforcement_key();
    // The serving path records a unit under its plane lane (`<plane><SEP>model`), as the metering rows
    // above are: since ROOT-TERM-CUT the node's card prices the lane on the plane's own card,
    // and a bare lane resolves to the absent root card, which prices every class at zero.
    let lane = super::admin_usage_history::llm_lane(LANE);
    let units = BTreeMap::from([(busbar_contract::test_units::UNIT_INPUT.into(), TOKENS)]);
    for _ in 0..2 {
        // The actual Store enforces caps across the fleet: as the serving path does, the node
        // tops up its lease on the key's capped buckets before the synchronous admission.
        gov.prepare_fleet_caps(&cost, &key, "", now).await;
        let _admitted = gov
            .try_admit(&cost, &key, "", now)
            .expect("the actual enforcement book admits the posting");
        gov.record_usage_served(&cost, &key, "", &lane, Some(PROVIDER), &units, now);
    }
    // THE COLD PATH (FX-SWEEP; was `flush_budgets`, a no-op since the switch, deleted by FX-B8):
    // the served node's money flusher commits the handed tails; wait for a tick after them, then
    // read through the one reader (the shared row has no writer since the switch).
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
    // The watermark only says the tails committed; the served cells stay dirty (this node's raw
    // usage custody) until the housekeeping tick's release pass lets go of every cell changed
    // before it (`GovState::release_tailed_budgets`, `run_budget_flusher`), on its own interval.
    // The boot hydrate below refuses a cell still in custody, so the test runs that one release
    // pass itself, as a running node's tick does (`ledger_ownership_cases::node_tick`), instead
    // of racing the housekeeping tick.
    gov.release_tailed_budgets();
    let group_bucket = &cost
        .group_named(GROUP)
        .expect("the actual day group")
        .buckets[0]
        .bucket_id;
    for (bucket_id, window) in [
        (
            KEY,
            busbar_kernel::governance::budget_window(busbar_kernel::governance::WINDOW_TOTAL, now),
        ),
        (
            group_bucket.as_str(),
            busbar_kernel::governance::budget_window(busbar_kernel::governance::WINDOW_DAY, now),
        ),
    ] {
        let ledger = busbar_kernel::governance::batch::bucket_totals(&store, bucket_id, window)
            .await
            .expect("the actual raw usage commit persists")
            .plain;
        assert_eq!(ledger.requests, 2);
        assert_eq!(ledger.billable_requests, 2);
        assert_eq!(
            ledger.tokens_for(&lane),
            Some(i128::from(TOKENS) * 2 * 10_i128.pow(busbar_contract::count::COUNT_SCALE))
        );
    }
    let (addr, server, _book) = served.into_parts();
    let response = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/admin/usage?window={bucket}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let view = json::parse_value(&response.bytes().await.expect("usage read")).expect("usage read");
    let admin = view["total"]["spend_micros"]
        .as_i64()
        .expect("the usage figure");
    gov.hydrate_node_budgets(&cost, 9_001, now)
        .await
        .expect("the key ledger hydrates");

    let group_cents = gov
        .derived_bucket_usage_async(
            &cost,
            group_bucket,
            busbar_kernel::governance::WINDOW_DAY,
            true,
            now,
        )
        .await
        .expect("the group bucket reads")
        .spend_cents;

    let key_cents = gov
        .derived_bucket_usage_async(
            &cost,
            KEY,
            busbar_kernel::governance::WINDOW_TOTAL,
            true,
            now,
        )
        .await
        .expect("the key bucket reads")
        .spend_cents;

    let scrape_cents = gov
        .viewed_bucket_usage_async(
            &cost,
            KEY,
            busbar_kernel::governance::WINDOW_TOTAL,
            true,
            now,
        )
        .await
        .expect("the metrics bucket reads")
        .spend_cents;

    let hook_micros = gov
        .budget_state(&cost, &enforcement_key(), now)
        .into_iter()
        .find(|bucket| bucket.bucket_id == KEY)
        .expect("the key budget state is present")
        .spend_micros_at_current_rate;

    eprintln!("\n── ONE RECORDED USAGE: 2 x {TOKENS} input tokens on `{LANE}`, one posting");
    eprintln!("   under a {RATE_EARNED} card and one under a {RATE_CURRENT} card ────────────");
    row(
        "THE ONE FUNCTION   price(ledger, history)  [micro]",
        one_micros,
    );
    row("GET /admin/usage                           [micro]", admin);
    row(
        "GET /groups/{g}/usage                      [cents]",
        group_cents,
    );
    row(
        "GET /keys/{id}/usage                       [cents]",
        key_cents,
    );
    row(
        "the metrics money view                    [cents]",
        scrape_cents,
    );
    row(
        "the hook seam    budget_state              [micro]",
        hook_micros,
    );
    eprintln!("   ─── the same five, in ONE unit (micro-units) ───");
    row("THE ONE FUNCTION", one_micros);
    row("GET /admin/usage", admin);
    row("GET /groups/{g}/usage", group_cents * MICROS_PER_CENT);
    row("GET /keys/{id}/usage", key_cents * MICROS_PER_CENT);
    row("the metrics money view", scrape_cents * MICROS_PER_CENT);
    row("the hook seam", hook_micros);

    assert_eq!(
        i128::from(admin),
        one.micros(),
        "the dated admin read and the one function are the same function"
    );
    assert_eq!(
        one_micros,
        39_000,
        "one posting at the {RATE_EARNED} card it was earned under ({}) plus one at the \
         {RATE_CURRENT} card in force now ({}) — #79 `BUSBAR-1.6.0.md:423`",
        (RATE_EARNED as i64) * (TOKENS as i64),
        (RATE_CURRENT as i64) * (TOKENS as i64),
    );

    let flat_micros = (RATE_CURRENT as i64) * (TOKENS as i64) * 2;
    assert_eq!(
        hook_micros, flat_micros,
        "the enforcement fold prices both postings at the card in force NOW"
    );
    assert_eq!(flat_micros, 24_000);
    for (surface, cents) in [
        ("GET /groups/{g}/usage", group_cents),
        ("GET /keys/{id}/usage", key_cents),
        ("the metrics money view", scrape_cents),
    ] {
        assert_eq!(
            cents, 2,
            "{surface} reads the enforcement book, which carries no instant, and then \
             projects to WHOLE MINOR UNITS — so {flat_micros} micro-units is served as 2 \
             cents and the remaining 4000 is dropped by the projection on top of the 15000 \
             dropped by pricing flat. PARKED."
        );
    }

    let served = group_cents * MICROS_PER_CENT;
    assert_eq!(
        one_micros - served,
        19_000,
        "the dated book says {one_micros}; the enforcement surfaces say {served}"
    );
    server.abort();
    println!("{WITNESS}");
}
