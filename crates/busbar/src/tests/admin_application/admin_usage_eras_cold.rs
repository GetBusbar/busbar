// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH, freeze bar 7's "eras" (designer 1A-switch, SW-DIFF2 review 17:23): a PRICE CHANGE
//! BETWEEN ERAS on the cold path, over the production boot and the actual Store, in two processes.
//!
//! Process 1 boots with card A (input 10 micro-units a token), spends A_TOKENS, takes a card edit
//! (an admin apply of the same document with input 1 micro-unit a token: card B), spends B_TOKENS,
//! and leaves only once its node's money writer has COMMITTED both (the one reader reads them from
//! the node rows: the cold commit, nothing flushed by the old path). Process 2 boots over the same
//! Store with card B (a restart: a new node, the history read back from the Store), spends C_TOKENS
//! and waits for their commit, then prices the key's spend.
//!
//! The figures, from the inputs (1 minor unit = 10,000 micro-units):
//! - era A bills A_TOKENS x 10 = 3,000,000 micro-units = 300;
//! - era B bills (B_TOKENS + C_TOKENS) x 1 = 1,000,000 micro-units = 100 (90 before the restart);
//! - before the restart 300 + 90 = 390, after it 300 + 100 = 400.
//!
//! The committed count P (A + B + C tokens) and the priced total T pin each era's share: T =
//! 10 x a + 1 x (P - a) has exactly one solution a, so T = 400 with P = 1,300,000 holds only when
//! era A bills exactly A_TOKENS at card A and every later token bills at card B (the restart
//! neither reprices era A at card B nor era B at card A).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use busbar_contract::json;
use busbar_contract::records::VirtualKey;
use busbar_kernel::cost::CostBasis;
use busbar_kernel::governance::GovState;
use busbar_kernel::persistence::facade::CoreStore;

use crate::root::test_plugins as plugins;

const PHASE: &str = "BUSBAR_ADMIN_USAGE_ERAS_COLD_PHASE";
const DIRECTORY: &str = "BUSBAR_ADMIN_USAGE_ERAS_COLD_DIRECTORY";
const WITNESS: &str = "admin usage eras cold phase completed";

const LANE: &str = "m-eras";
const PROVIDER: &str = "eras-fixture";
const KEY: &str = "vk_eras_cold";

/// Card A's input rate (nano-units a token: 10 micro-units) and card B's (1 micro-unit, written
/// in the document's micro-units).
const CARD_A_NANOS: u64 = 10_000;
const CARD_B_MICROS: u64 = 1;
const CARD_B_NANOS: u64 = CARD_B_MICROS * 1_000;
const A_TOKENS: u64 = 300_000;
const B_TOKENS: u64 = 900_000;
const C_TOKENS: u64 = 100_000;
/// Micro-units in one minor unit (`DerivedUsage::spend_cents`).
const MICROS_PER_MINOR: u64 = 10_000;

/// Each era's bill in minor units, from the inputs above.
const ERA_A: i64 = (A_TOKENS * (CARD_A_NANOS / 1_000) / MICROS_PER_MINOR) as i64;
const ERA_B_BEFORE_RESTART: i64 = (B_TOKENS * CARD_B_MICROS / MICROS_PER_MINOR) as i64;
const ERA_B: i64 = ((B_TOKENS + C_TOKENS) * CARD_B_MICROS / MICROS_PER_MINOR) as i64;

/// Run the two phases, each in its own process over one Store directory, in order.
fn phases() {
    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let directory = Directory(plugins::scratch(PHASE));
    let name = std::thread::current()
        .name()
        .expect("the test runner names its exact test thread")
        .to_string();
    for phase in ["first", "restart"] {
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(PHASE, phase)
                .env(DIRECTORY, &directory.0)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("start the isolated eras phase"),
        );
        let until = std::time::Instant::now() + std::time::Duration::from_secs(120);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                let mut output = String::new();
                std::io::Read::read_to_string(&mut child.0.stdout.take().unwrap(), &mut output)
                    .expect("the phase's output reads");
                assert!(status.success(), "the {phase} eras phase failed: {status}");
                if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output) {
                    return;
                }
                assert!(
                    output.contains(WITNESS),
                    "the {phase} eras phase did not finish its assertions: {output}"
                );
                break;
            }
            assert!(
                std::time::Instant::now() < until,
                "the {phase} eras phase timed out"
            );
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
    }
}

/// One served process over `directory`'s actual Store, its card's input at `input_nanos`.
async fn application(
    directory: &Path,
    first: bool,
    input_nanos: u64,
) -> crate::distribution::rig::native_admin::ServedAdmin {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let store_library = plugins::application_store_library();
    let module = plugins::native_image(&store_library).name;
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    if first {
        let manifest =
            plugins::native_manifest("store", &store_library, plugins::FIXTURE_PUBLISHER);
        let archive = plugins::signed(
            &crate::dist_root_install::release_key(),
            manifest,
            &std::fs::read(store_library).expect("the actual Store artifact reads"),
        );
        std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
        std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
        std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    }
    let settings = plugins::application_store_settings(directory);
    let operator =
        crate::distribution::rig::native_admin::bind_operator(&plugins::trusted_config(directory));
    let mut document = serde_json::json!({
        "providers": {},
        "pools": {"rate_card": BTreeMap::from([(
            LANE,
            super::admin_usage_history::token_entry(input_nanos, 0, 0, input_nanos),
        )])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({
        "module": operator,
        "settings": { "sha256": plugins::operator_sha256_of(&operator_token) },
    });
    let provider_defs = super::admin_usage_history::complete_usage_fixture(
        &mut document,
        directory,
        &[(LANE, PROVIDER)],
    );
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            plugins::trusted_config(directory),
        )
        .without_overlay()
        .providers(provider_defs),
    )
    .await;
    // As `main` does right after Store admission: leaving on purpose hands an owned first start
    // over, so the restart takes the namespace at once.
    crate::root::exit::arm(&prepared.core());
    prepared.serve(app).await
}

/// Leave the process on purpose, as `main` leaves (the restart idempotency phases' leave).
async fn leave(served: crate::distribution::rig::native_admin::ServedAdmin) {
    let (_addr, handle, kept) = served.into_parts();
    handle.abort();
    crate::root::exit::hand_over_before_return();
    kept.stop().await;
}

fn key() -> VirtualKey {
    VirtualKey {
        id: KEY.to_string(),
        generation_hash: format!("hash-{KEY}"),
        name: KEY.to_string(),
        enabled: true,
        ..Default::default()
    }
}

/// `tokens` input tokens spent by the key on the priced llm lane, now (the era in force now).
fn spend(gov: &GovState, cost: &CostBasis, key: &VirtualKey, tokens: u64) {
    gov.record_usage(
        cost,
        key,
        "",
        &super::admin_usage_history::llm_lane(LANE),
        &BTreeMap::from([("input".to_string(), tokens)]),
        busbar_kernel::store::now(),
    );
}

/// The key's input tokens the one reader reads COMMITTED in the Store (frozen base + every node's
/// rows), in micro-units. Nothing reads below zero.
async fn committed_input(store: &Arc<CoreStore>) -> i128 {
    let window = busbar_kernel::governance::budget_window(
        busbar_kernel::governance::WINDOW_TOTAL,
        busbar_kernel::store::now(),
    );
    let totals = busbar_kernel::governance::batch::bucket_totals(store, KEY, window)
        .await
        .expect("the one reader reads the key's bucket");
    assert!(
        totals.deficits.is_empty(),
        "nothing reads below zero: {:?}",
        totals.deficits
    );
    totals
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
        .sum()
}

/// THE COLD COMMIT: wait (bounded) until the node's money writer has committed `tokens` input
/// tokens of the key in total; the money flusher commits on its own interval.
async fn committed(store: &Arc<CoreStore>, tokens: u64) {
    let want = busbar_contract::Count::from(tokens).micros();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let read = committed_input(store).await;
        if read == want {
            return;
        }
        assert!(
            read < want,
            "never more than was spent is committed: {read} > {want} micro-units"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the money writer committed {read} of {want} micro-units within 30 s"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// The key's priced spend in minor units, read through the governance read the admin usage route
/// answers from.
async fn priced(gov: &GovState, cost: &CostBasis) -> i64 {
    gov.usage_for_async(cost, KEY, busbar_kernel::store::now())
        .await
        .expect("the key's spend prices")
        .expect("the key exists")
        .spend_cents
}

#[tokio::test]
async fn a_price_change_between_eras_bills_each_era_at_its_own_card_across_a_cold_restart() {
    let Ok(phase) = std::env::var(PHASE) else {
        phases();
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    let directory = PathBuf::from(std::env::var(DIRECTORY).expect("the phases' Store directory"));
    assert_eq!(ERA_A, 300, "era A: 300,000 tokens at 10 micro-units");
    assert_eq!(ERA_B_BEFORE_RESTART, 90, "era B: 900,000 tokens at 1");
    assert_eq!(ERA_B, 100, "era B: 1,000,000 tokens at 1");
    match phase.as_str() {
        "first" => {
            let served = application(&directory, true, CARD_A_NANOS).await;
            let app = served.current();
            let gov = app
                .governance
                .clone()
                .expect("the actual Store opened governance");
            let store = gov
                .core_store_handle()
                .expect("the actual Store remains admitted");
            let key = key();
            store.identity().put_key(&key).await.expect("the key");

            // ERA A: card A in force.
            spend(&gov, &app.cost, &key, A_TOKENS);
            // THE CARD EDIT: the same document with card B, published as an admin apply
            // publishes it (a new history entry from now on).
            // The document writes micro-units: 1 is CARD_B_MICROS.
            let edited = served
                .publish_document(
                    |document| {
                        document["pools"]["rate_card"][LANE]["units"]["input"] = json::json!(1);
                        document["pools"]["rate_card"][LANE]["units"]["cache_write"] =
                            json::json!(1);
                    },
                    |_| {},
                )
                .await;
            std::thread::sleep(std::time::Duration::from_millis(2));
            let gov = edited
                .governance
                .clone()
                .expect("the edited generation keeps governance");
            // ERA B: card B in force.
            spend(&gov, &edited.cost, &key, B_TOKENS);
            assert_eq!(
                priced(&gov, &edited.cost).await,
                ERA_A + ERA_B_BEFORE_RESTART,
                "before the restart: era A at card A (300) + era B at card B (90)"
            );

            // THE COLD COMMIT: both eras committed by this node's money writer before it leaves.
            committed(&store, A_TOKENS + B_TOKENS).await;
            leave(served).await;
        }
        "restart" => {
            // A new process, a new node, over the same Store; its document states card B.
            let served = application(&directory, false, CARD_B_NANOS).await;
            assert!(
                crate::root::kernel::ROOT_RATE_CARD
                    .history()
                    .expect("the restart read the dated history back")
                    .len()
                    >= 2,
                "card A's entry survives the restart beside card B's"
            );
            let app = served.current();
            let gov = app
                .governance
                .clone()
                .expect("the actual Store opened governance");
            let store = gov
                .core_store_handle()
                .expect("the actual Store remains admitted");
            assert_eq!(
                committed_input(&store).await,
                busbar_contract::Count::from(A_TOKENS + B_TOKENS).micros(),
                "the restart reads both eras committed, exactly"
            );

            // A PRICED SPEND after the restart, in era B, committed cold.
            spend(&gov, &app.cost, &key(), C_TOKENS);
            committed(&store, A_TOKENS + B_TOKENS + C_TOKENS).await;
            assert_eq!(
                priced(&gov, &app.cost).await,
                ERA_A + ERA_B,
                "after the restart: era A at card A (300) + era B at card B (100)"
            );
            leave(served).await;
        }
        other => panic!("unknown phase {other}"),
    }
    println!("{WITNESS}");
}
