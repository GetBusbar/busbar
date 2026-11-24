// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::json;

#[test]
fn measurement_card_history_keeps_exact_open_classes_and_legacy_absence() {
    use busbar_kernel::config::rate_card::RateCardFields;
    use busbar_kernel_ledger::cost::{measurement_lane, LaneClass, UnitRate};
    let lane = measurement_lane("store", "primary");
    let nanos = (1_u64 << 53) + 1;
    let mut fields = RateCardFields::default();
    cells_onto(&mut fields, &[(LaneClass::new(&lane, "input"), nanos)]);
    assert!(fields.rate_card.is_none());
    assert!(fields.plane_rate_cards.is_empty());
    assert_eq!(
        fields.plugin_rate_cards["store"]["primary"]["input"],
        UnitRate::from_nanos(nanos)
    );
    let before = fields.clone();
    cells_onto(&mut fields, &[]);
    assert_eq!(fields, before, "empty correction retains common rates");
    let rates = fields.rates();
    let raw = rates.raw();
    let card = super::rate_card_from_raw(&raw);
    assert!(!card.pricing_enabled());
    let form = super::PriceTableForm::of(&raw, &card);
    assert_eq!(form.to_fields(), fields);
    assert_eq!(
        form.rate_card().lane_pricing(&lane).class_price("input"),
        busbar_kernel_ledger::cost::ClassPrice::Nanos(nanos),
    );
}

#[test]
fn an_apply_moves_the_head_and_leaves_a_pinned_reader_on_the_snapshot_it_took() {
    let holder = RootHistory::default();
    assert!(
        holder.pin().is_none(),
        "a holder that has heard no apply prices nothing"
    );

    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(3), 1_000);
    let admitted = holder.pin().expect("the first apply put an entry in place");
    assert_eq!(
        fee_at(&admitted, 1_000),
        30_000_000,
        "the first apply's fee did not reach the entry a reader resolves to"
    );

    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(11), 2_000);
    assert_eq!(
        fee_at(&admitted, 5_000),
        30_000_000,
        "a reader that pinned before the apply was repriced by it, at every instant of its life"
    );
    let next = holder
        .pin()
        .expect("the second apply put an entry in place");
    assert_eq!(
        fee_at(&next, 5_000),
        110_000_000,
        "the apply did not reach the next admission's snapshot"
    );
}

fn fee_at(pinned: &PinnedHistory, at: u64) -> u128 {
    pinned
        .view()
        .rate_card_at(at)
        .expect("an entry covers the instant")
        .1
        .fee_unit_price_nanos()
}

#[test]
fn a_reload_appends_and_never_rewrites_the_entry_before_it() {
    let holder = RootHistory::default();
    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(3), 1_000);
    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(11), 2_000);
    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(29), 3_000);

    assert_eq!(
        holder.len(),
        3,
        "three applies left fewer than three entries, so one of them overwrote another"
    );

    let head = holder.pin().expect("three applies put a head in place");
    let view = head.view();
    let entries = view.entries();
    assert_eq!(
        entries[0].rate_card().fee_unit_price_nanos(),
        30_000_000,
        "the entry the first apply wrote was rewritten by a later one"
    );
    assert_eq!(
        entries[0].seq(),
        busbar_kernel_ledger::cost::HistorySeq(0),
        "the first entry was renumbered, which unmakes every invoice that named a snapshot"
    );
    assert_eq!(entries[1].rate_card().fee_unit_price_nanos(), 110_000_000);
    assert_eq!(entries[2].rate_card().fee_unit_price_nanos(), 290_000_000);
}

#[test]
fn an_instant_before_a_reload_resolves_to_the_entry_that_was_in_force_then() {
    let holder = RootHistory::default();
    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(3), 1_000);
    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(11), 2_000);

    let head = holder.pin().expect("two applies put a head in place");
    assert_eq!(
        fee_at(&head, 1_500),
        30_000_000,
        "a unit that arrived before the reload was re-priced at the card that replaced it"
    );
    assert_eq!(
        fee_at(&head, 2_500),
        110_000_000,
        "a unit that arrived after the reload was priced at the card it superseded"
    );
}

#[test]
fn the_first_entry_covers_every_instant_before_the_boot_that_wrote_it() {
    let holder = RootHistory::default();
    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(3), 9_000_000);
    let head = holder.pin().expect("the apply put an entry in place");
    assert_eq!(
        fee_at(&head, 0),
        30_000_000,
        "instant zero fell in a hole, so a pre-boot row prices at nothing"
    );
    assert_eq!(fee_at(&head, 8_999_999), 30_000_000);
}

#[test]
fn every_config_apply_records_the_generation_that_wrote_it() {
    let holder = RootHistory::default();
    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(3), 1_000);
    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(11), 2_000);
    let head = holder.pin().expect("two applies put a head in place");
    let view = head.view();
    let epochs: Vec<busbar_kernel_ledger::cost::Author> =
        view.entries().iter().map(|e| e.author().clone()).collect();
    assert_eq!(
        epochs,
        vec![
            busbar_kernel_ledger::cost::Author::Config { policy_epoch: 0 },
            busbar_kernel_ledger::cost::Author::Config { policy_epoch: 1 },
        ]
    );
}

#[test]
fn the_card_an_apply_builds_carries_its_configured_fee_at_the_one_scale() {
    let holder = RootHistory::default();
    holder.apply(
        super::rate_card_from_config(
            std::iter::empty::<(&str, busbar_contract::billing::ClassRates)>(),
            7,
            true,
        ),
        1_000,
    );
    let head = holder.pin().expect("the apply put an entry in place");
    let view = head.view();
    let (_, card) = view.rate_card_at(1_000).expect("an entry covers it");
    assert_eq!(card.fee(), 7, "the configured fee reached the card unmoved");
    assert_eq!(
        card.fee_unit_price_nanos(),
        7 * busbar_kernel_ledger::cost::NANOS_PER_CENT,
        "the fee lifts to nano-units at the one scale and no other"
    );
}

/// Price whole counts dated by a legacy timestamp era through the production entry point.
fn price_legacy<'a>(
    rows: impl IntoIterator<Item = (&'a str, u64, &'a std::collections::BTreeMap<String, u64>)>,
    fees: impl IntoIterator<Item = (u64, u64)>,
    window_start_ms: u64,
    live: &busbar_kernel_ledger::cost::RateCard,
    dated: Option<busbar_kernel_ledger::usage::DatedHistory<'_>>,
) -> Result<busbar_kernel_ledger::cost::Money, busbar_kernel_ledger::cost::MoneyError> {
    use busbar_kernel_ledger::cost::{Count, RawRateEra};
    let rows: Vec<(&str, RawRateEra, std::collections::BTreeMap<String, Count>)> = rows
        .into_iter()
        .map(|(lane, era, counts)| {
            let counts = counts
                .iter()
                .map(|(class, n)| (class.clone(), Count::from(*n)))
                .collect();
            (lane, RawRateEra::legacy(era), counts)
        })
        .collect();
    busbar_kernel_ledger::usage::price_dated_counts_raw(
        rows.iter().map(|(lane, era, counts)| (*lane, *era, counts)),
        // The fee walk is replayed, so it is collected once (9ee3661f1b: `IntoIter: Clone`).
        fees.into_iter()
            .map(|(era, n)| (RawRateEra::legacy(era), n))
            .collect::<Vec<_>>(),
        window_start_ms,
        live,
        dated,
    )
}

#[test]
fn a_card_edit_mid_window_prices_an_open_class_in_both_eras_and_refuses_neither() {
    let zero = busbar_contract::billing::ClassRates::from_pairs([
        (
            busbar_contract::test_units::UNIT_INPUT,
            busbar_kernel_ledger::cost::representable_nano_rate(0.0),
        ),
        (
            busbar_contract::test_units::UNIT_OUTPUT,
            busbar_kernel_ledger::cost::representable_nano_rate(0.0),
        ),
        (
            busbar_contract::test_units::UNIT_CACHE_READ,
            busbar_kernel_ledger::cost::representable_nano_rate(0.0),
        ),
        (
            busbar_contract::test_units::UNIT_CACHE_WRITE,
            busbar_kernel_ledger::cost::representable_nano_rate(0.0),
        ),
    ]);
    let lanes = [("rerank".to_string(), zero)];
    let era = |nanos: u64| [("rerank".to_string(), "search_units".to_string(), nanos)];
    let (before, after) = (era(5_000), era(3_000));
    let no_fees = busbar_kernel::config::PlaneFeesMap::new();
    let raw = |units| busbar_kernel::rate_apply::RawRates {
        lanes: &lanes,
        units,
        flat_minor: 0,
        present: true,
        plane_fees: &no_fees,
    };

    let holder = RootHistory::default();
    holder.apply(super::rate_card_from_raw(&raw(&before)), 1_000);
    holder.apply(super::rate_card_from_raw(&raw(&after)), 2_000);
    let history = holder.history().expect("two applies are a history");
    let live = super::rate_card_from_raw(&raw(&after));

    let earned_before = std::collections::BTreeMap::from([("search_units".to_string(), 1_000_000)]);
    let earned_after = std::collections::BTreeMap::from([("search_units".to_string(), 2_000_000)]);
    let priced = price_legacy(
        [
            ("rerank", 0, &earned_before),
            ("rerank", 2_000, &earned_after),
        ],
        [],
        0,
        &live,
        Some(busbar_kernel_ledger::usage::DatedHistory::of(&history)),
    )
    .expect("an open class the older era's card priced must price, not refuse");
    assert_eq!(
        priced.micros(),
        11_000_000,
        "each era at the open-class rate in force when it was earned"
    );
}

#[test]
fn a_fee_edit_mid_window_prices_each_era_at_the_plane_fee_in_force() {
    use busbar_kernel_ledger::cost::{plane_fee_lane, PlaneFees, PER_REQUEST};
    let fees = |per_request| {
        let f = PlaneFees {
            per_request,
            per_session: 0,
        };
        busbar_kernel::config::PlaneFeesMap::from([("tp".to_string(), f)])
    };
    let (before, after) = (fees(3), fees(7));
    let raw = |plane_fees| busbar_kernel::rate_apply::RawRates {
        lanes: &[],
        units: &[],
        flat_minor: 5,
        present: false,
        plane_fees,
    };
    let holder = RootHistory::default();
    holder.apply(super::rate_card_from_raw(&raw(&before)), 1_000);
    holder.apply(super::rate_card_from_raw(&raw(&after)), 2_000);
    let history = holder.history().expect("two applies are a history");
    let live = super::rate_card_from_raw(&raw(&after));
    let lane = plane_fee_lane("tp");
    let two = std::collections::BTreeMap::from([(PER_REQUEST.to_string(), 2)]);
    let one = std::collections::BTreeMap::from([(PER_REQUEST.to_string(), 1)]);
    let priced = price_legacy(
        [(lane.as_str(), 0, &two), (lane.as_str(), 2_000, &one)],
        [],
        0,
        &live,
        Some(busbar_kernel_ledger::usage::DatedHistory::of(&history)),
    )
    .expect("a plane's fee units price");
    assert_eq!(priced.minor(), 13, "each era at the plane fee in force");
}

#[test]
fn the_arrival_door_opens_the_callers_hold() {
    let kernel = new_kernel();
    let door = AdmissionDoor;
    let hold = busbar_kernel::inflight::arrival_hold(
        &kernel,
        &door,
        PrincipalId::new("k-7"),
        kernel.next_call(),
    );
    assert_eq!(hold.principal(), &PrincipalId::new("k-7"));
}

#[tokio::test]
async fn the_units_assemble_from_values_configuration_decided() {
    let fixture = crate::root::durability::tests::NativeFixture::new(7).await;
    let durability = fixture.book().await;

    let kernel = new_kernel();
    let units = ProductionUnits::new(
        &kernel,
        durability,
        crate::root::units_admin::AdminBinding::new(
            std::sync::Arc::new(crate::root::units_admin::RefusingDispatch),
            crate::root::units_admin::operator_door(),
        ),
        None,
    );

    let durability = units.durability.lock().expect("durability lock");
    assert!(!durability.on_disk());
}

/// A store that writes down every primitive it is asked for, so a test can say WHICH store a call
/// landed on rather than inferring it from an `Ok`.
#[derive(Default)]
struct ReachedStore(Mutex<Vec<String>>);

impl ReachedStore {
    fn note(&self, line: String) {
        self.0.lock().expect("the log lock").push(line);
    }

    fn reached(&self) -> Vec<String> {
        self.0.lock().expect("the log lock").clone()
    }
}

impl busbar_kernel::persistence::recovery_api::Store for ReachedStore {
    fn chain_break<'a>(
        &'a self,
        _admin: &'a busbar_contract::caps::Grant<busbar_contract::caps::AdminVerb>,
    ) -> busbar_kernel::persistence::recovery_api::StoreCall<'a> {
        Box::pin(async move {
            self.note("chain_break".to_string());
            Ok(())
        })
    }

    fn store_restore<'a>(
        &'a self,
        _admin: &'a busbar_contract::caps::Grant<busbar_contract::caps::AdminVerb>,
        backup_ref: &'a str,
    ) -> busbar_kernel::persistence::recovery_api::StoreCall<'a> {
        Box::pin(async move {
            self.note(format!("store_restore {backup_ref}"));
            Ok(())
        })
    }
}

#[tokio::test]
async fn the_admin_units_over_a_book_reach_that_books_store_for_every_recovery_verb() {
    let configured = Arc::new(ReachedStore::default());
    let core = crate::root::real_store::core().await;
    let budget = busbar_kernel::persistence::journal::BufferBudget {
        records: 128,
        bytes: 1024 * 1024,
    };
    let journal = busbar_kernel::persistence::journal::RuntimeJournal::open(core, 37, budget)
        .await
        .expect("native journal");
    let mut book = crate::root::durability::node_book(journal, budget)
        .await
        .expect("native book");
    book.verb_store = Some(Arc::clone(&configured) as _);
    let units = ProductionUnits::admin_over_book(
        Arc::new(crate::root::units_admin::RefusingDispatch),
        crate::root::units_admin::operator_door(),
        &book,
    );
    let store = units
        .store
        .as_ref()
        .expect("units over a book with a configured store hold a store");

    store
        .chain_break(&units.admin_verb_token)
        .await
        .expect("chain_break applies");
    store
        .store_restore(&units.admin_verb_token, "nightly")
        .await
        .expect("store_restore applies");

    assert_eq!(
        configured.reached(),
        vec![
            "chain_break".to_string(),
            "store_restore nightly".to_string(),
        ],
        "every recovery primitive landed on the book's configured store"
    );
}

#[test]
fn the_interner_leaks_a_repeated_key_once() {
    let mut registration = new_registration();
    let first = registration
        .key("lane-a")
        .expect("an unfrozen image interns a key");
    let second = registration
        .key("lane-a")
        .expect("a repeated key is the same key");
    assert!(std::ptr::eq(first, second));
    assert_eq!(registration.len(), 1);
}

#[test]
fn the_holder_hands_a_reader_the_whole_history_and_an_unresolved_node_none() {
    let holder = RootHistory::default();
    assert!(
        holder.history().is_none(),
        "a node that has resolved no configuration has no history to hand over"
    );

    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(3), 1_000);
    holder.apply(busbar_kernel_ledger::cost::RateCard::absent(11), 2_000);
    let history = holder.history().expect("two applies are a history");
    assert_eq!(
        history.len(),
        2,
        "the reader sees every entry, not just the head"
    );
    assert_eq!(
        history.head(),
        Some(busbar_kernel_ledger::cost::HistorySeq(1)),
        "and the numbers are the holder's own, so a snapshot names the same entry twice"
    );
}

#[test]
fn the_usage_read_answers_with_the_process_history() {
    use busbar_kernel::rate_apply::RateEpoch as _;
    const CHILD: &str = "BUSBAR_CARD_REPRICER_TEST_CHILD";
    const WITNESS: &str = "populated PriceTableRepricer history witness completed";
    if std::env::var_os(CHILD).is_none() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let module = module_path!()
            .split_once("::")
            .expect("a crate-qualified module")
            .1;
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg(format!(
                    "{module}::the_usage_read_answers_with_the_process_history"
                ))
                .arg("--nocapture")
                .env(CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("the isolated test process starts"),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.0.try_wait().expect("the test process status reads") {
                use std::io::Read as _;
                let mut output = String::new();
                child
                    .0
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_string(&mut output)
                    .unwrap();
                assert!(
                    status.success(),
                    "the populated process-history witness failed: {status}"
                );
                assert!(
                    output.contains(WITNESS)
                        || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
                    "the exact child test did not complete its witness: {output}"
                );
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the isolated history test did not exit"
            );
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
    }
    assert!(
        ROOT_RATE_CARD.history().is_none(),
        "the child starts with no resolved history"
    );
    ROOT_RATE_CARD.apply(busbar_kernel_ledger::cost::RateCard::absent(3), 1_000);
    ROOT_RATE_CARD.apply(busbar_kernel_ledger::cost::RateCard::absent(11), 2_000);
    let held = PriceTableRepricer
        .history()
        .expect("two actual applies are visible to the usage read");
    let process = ROOT_RATE_CARD
        .history()
        .expect("the process holds those applies");
    assert!(
        Arc::ptr_eq(&held, &process),
        "the read shares the actual process history"
    );
    assert_eq!(held.len(), 2);
    assert_eq!(
        held.head(),
        Some(busbar_kernel_ledger::cost::HistorySeq(1)),
        "the read names the second real entry"
    );
    ROOT_RATE_CARD.apply(busbar_kernel_ledger::cost::RateCard::absent(29), 3_000);
    let next = PriceTableRepricer
        .history()
        .expect("the subsequent apply is visible");
    assert_eq!(next.len(), 3);
    assert!(Arc::ptr_eq(&next, &ROOT_RATE_CARD.history().unwrap()));
    assert_eq!(held.len(), 2, "the earlier reader keeps its own snapshot");
    println!("{WITNESS}");
}

#[tokio::test]
async fn actual_card_store_and_root_rate_apply_gate_the_real_app_generation_commit() {
    use busbar_kernel::rate_apply::{RateApply, RateEpoch};
    const CHILD: &str = "BUSBAR_CONFIRMED_CARD_GENERATION_CHILD";
    const WITNESS: &str = "actual confirmed card generation witness completed";
    const BOOT_FEE: i64 = 3;
    const FIRST_FEE: i64 = 7;
    const SECOND_FEE: i64 = 11;
    if std::env::var_os(CHILD).is_none() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let module = module_path!().split_once("::").unwrap().1;
        let mut child = Child(std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(format!("{module}::actual_card_store_and_root_rate_apply_gate_the_real_app_generation_commit"))
            .arg("--nocapture").env(CHILD, "1")
            .stdout(std::process::Stdio::piped()).spawn().unwrap());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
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
                assert!(
                    status.success(),
                    "the actual generation witness failed: {status}: {output}"
                );
                assert!(
                    output.contains(WITNESS)
                        || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
                    "the exact witness did not finish: {output}"
                );
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the actual generation witness timed out"
            );
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
    }
    crate::dist_root_install::install();
    let release = crate::root::test_plugins::key(0x5a);
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = crate::root::test_plugins::scratch("confirmed-card-generation");
    std::fs::write(
        directory.join("store.tar.gz"),
        crate::root::test_plugins::signed(&release, manifest, &library),
    )
    .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);

    crate::register_protocols();
    crate::register_diagnostics();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        &json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual product deployment parses");
    // The process connector is already built: `dist_root_install::install()` above boots it once.
    let plugins = crate::root::test_plugins::trusted_config_with_key(
        &directory,
        &crate::root::test_plugins::key(0x5a),
    );
    let (core, faults) = native_price_backend().await;
    // ROOT-TERM-CUT: core charges no flat fee of its own; a configured per-request fee is a
    // plane's (`<term>.fees.per_request`), so each generation's card differs by that plane's fee.
    let fee_of = |fee: i64| {
        busbar_kernel::config::PlaneFeesMap::from([(
            PLANE.to_string(),
            busbar_kernel_ledger::cost::PlaneFees {
                per_request: fee,
                per_session: 0,
            },
        )])
    };
    let boot = busbar_kernel::config::rate_card::RateCardFields {
        plane_fees: fee_of(BOOT_FEE),
        ..Default::default()
    };
    ROOT_RATE_CARD.keep_in_store(core, 1).unwrap();
    ROOT_RATE_CARD.rate_card_applied(&boot, "actual boot");
    ROOT_RATE_CARD.boot_in_store(None).await.unwrap();
    let build = async |fee, prior: Option<&busbar_kernel::state::App>| {
        let mut cfg = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the actual product deployment resolves for this generation");
        cfg.plane_fees = fee_of(fee);
        if let Some(prior) = prior {
            cfg.limits.request_body_max_bytes = prior
                .limits
                .as_ref()
                .unwrap()
                .request_body_max_bytes
                .saturating_add(1);
        }
        let (app, _, limits) = crate::root::real_store::build_app(
            crate::root::test_plugins::plaintext_listeners(cfg),
            plugins.clone(),
            None,
            Default::default(),
            Default::default(),
            (None, None),
            prior,
            &(Arc::new(crate::root::door_steps::Rules::default())
                as Arc<dyn busbar_kernel::appbuild::RootRules>),
        )
        .await
        .unwrap();
        (Arc::new(app), limits)
    };
    let (boot_app, limits) = build(BOOT_FEE, None).await;
    limits.keep().await.unwrap();
    let handle = busbar_kernel::state::AppHandle::new(boot_app);
    let pinned = ROOT_RATE_CARD.pin().unwrap();
    for (fee, fail_activation) in [(FIRST_FEE, false), (SECOND_FEE, true)] {
        let before = handle.load();
        let before_generation = before
            .config_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let before_limits = busbar_kernel::config::limits::installed();
        let before_era = PriceTableRepricer.era_at(busbar_kernel::store::now_ms());
        let before_own = ROOT_RATE_CARD.rate_card_store().unwrap().own();
        let card = busbar_kernel::config::rate_card::RateCardFields {
            plane_fees: fee_of(fee),
            ..Default::default()
        };
        if fail_activation {
            drop(
                PriceTableRepricer
                    .prepare(&card, &card.rates().raw(), "saved actual candidate")
                    .await
                    .unwrap(),
            );
        }
        faults
            .refuse
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (next, limits) = build(fee, Some(&before)).await;
        assert!(handle
            .commit_rates_and_swap(next, || Ok(()), limits, "actual generation refusal")
            .await
            .is_err());
        let store = ROOT_RATE_CARD.rate_card_store().unwrap();
        let candidate = store.pending().unwrap();
        assert!(Arc::ptr_eq(&handle.load(), &before));
        assert_eq!(handle.load().config_version, before.config_version);
        assert_eq!(
            before
                .config_generation
                .load(std::sync::atomic::Ordering::Acquire),
            before_generation,
            "a refused candidate must not invalidate the still-published auth generation"
        );
        assert_eq!(store.own(), before_own);
        assert_eq!(
            PriceTableRepricer.era_at(busbar_kernel::store::now_ms()),
            before_era
        );
        assert_eq!(
            busbar_kernel::config::limits::installed().map(|limits| limits.request_body_max_bytes),
            before_limits
                .as_ref()
                .map(|limits| limits.request_body_max_bytes)
        );
        faults
            .refuse
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let (next, limits) = build(fee, Some(&before)).await;
        let candidate_body_max = next.limits.as_ref().unwrap().request_body_max_bytes;
        assert_ne!(
            before_limits
                .as_ref()
                .map(|limits| limits.request_body_max_bytes),
            Some(candidate_body_max),
            "the candidate must change the installed limit"
        );
        handle
            .reload_rates_and_swap(
                next.clone(),
                || Ok(()),
                limits,
                "explicit actual generation recovery",
            )
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&handle.load(), &next));
        assert_eq!(handle.load().config_version, before.config_version + 1);
        assert_eq!(
            busbar_kernel::config::limits::installed().map(|limits| limits.request_body_max_bytes),
            Some(candidate_body_max),
            "confirmed publication installs the candidate's limit"
        );
        assert_eq!(store.own(), Some((candidate, card)));
        assert_eq!(
            PriceTableRepricer
                .era_at(busbar_kernel::store::now_ms())
                .entry_id,
            Some(candidate.id())
        );
        assert!(store.pending().is_none());
    }
    assert_eq!(ROOT_RATE_CARD.rate_card_store().unwrap().entries().len(), 3);
    assert_eq!(
        pinned
            .view()
            .rate_card_at(busbar_kernel::store::now_ms())
            .unwrap()
            .1
            .plane_fee_rate_card(PLANE)
            .fee(),
        BOOT_FEE
    );
    println!("{WITNESS}");
}

const FLAT_LANE: &str = "gpt";

const PLANE: &str = "planex";

const PLANE_LANE: &str = "planex\u{1f}search";

const BOOT_A: u64 = 1_000;
const EARNED_A: u64 = 10_000;
const APPLIED_B: u64 = 20_000;
const EARNED_B: u64 = 30_000;
const REBOOT_CHANGED: u64 = 50_000;

fn tiers(input: f64) -> busbar_contract::billing::ClassRates {
    busbar_contract::billing::ClassRates::from_pairs([
        (
            busbar_contract::test_units::UNIT_INPUT,
            busbar_kernel_ledger::cost::representable_nano_rate(input),
        ),
        (
            busbar_contract::test_units::UNIT_OUTPUT,
            busbar_kernel_ledger::cost::representable_nano_rate(0.0),
        ),
        (
            busbar_contract::test_units::UNIT_CACHE_READ,
            busbar_kernel_ledger::cost::representable_nano_rate(0.0),
        ),
        (
            busbar_contract::test_units::UNIT_CACHE_WRITE,
            busbar_kernel_ledger::cost::representable_nano_rate(0.0),
        ),
    ])
}

fn lanes_at(price: f64) -> Vec<(String, busbar_contract::billing::ClassRates)> {
    vec![
        (FLAT_LANE.to_string(), tiers(price)),
        (format!("{PLANE}\u{1f}"), tiers(0.0)),
        (PLANE_LANE.to_string(), tiers(2.0 * price)),
    ]
}

fn plane_fees() -> busbar_kernel::config::PlaneFeesMap {
    busbar_kernel::config::PlaneFeesMap::from([(
        PLANE.to_string(),
        busbar_kernel_ledger::cost::PlaneFees {
            per_request: 7,
            per_session: 11,
        },
    )])
}

fn fields_at(price: f64) -> busbar_kernel::config::rate_card::RateCardFields {
    let lanes = lanes_at(price);
    let fees = plane_fees();
    let units = [("gpt".to_string(), "search_units".to_string(), 2_000)];
    let raw = busbar_kernel::rate_apply::RawRates {
        lanes: &lanes,
        units: &units,
        flat_minor: 4,
        present: true,
        plane_fees: &fees,
    };
    super::PriceTableForm::of(&raw, &super::rate_card_from_raw(&raw)).to_fields()
}
async fn seed_price(
    core: &busbar_kernel::persistence::facade::CoreStore,
    card: busbar_kernel::config::rate_card::RateCardFields,
    at: u64,
) {
    use busbar_kernel::governance::persistence::prices::{
        Activation, EntryAuthor, Outcome, StoredEntry,
    };
    use busbar_kernel_ledger::cost::EntryKey;
    let prices = core.prices();
    let snapshot = prices.snapshot().await.unwrap();
    let opening = snapshot.entries.is_empty();
    let entry = StoredEntry {
        key: EntryKey::new(at, 7u64.to_be_bytes(), snapshot.entries.len() as u32),
        effective_from: if opening { 0 } else { at },
        effective_until: None,
        appended_at: at,
        author: if opening {
            EntryAuthor::Opening {}
        } else {
            EntryAuthor::Change
        },
        actor: "native fixture".into(),
        base: snapshot.head,
        writer: 7,
        set_fields: Vec::new(),
        rate_card: card,
        correction: None,
    };
    let key = entry.key;
    let mut prepare = prices.prepare(entry, true).await.unwrap();
    assert_eq!(prices.submit(&mut prepare).await.unwrap(), Outcome::Applied);
    let mut authorize = prices
        .authorize_activation(
            key,
            Activation {
                effective_from: if opening { 0 } else { at },
            },
        )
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
}
async fn price_holder(
    core: Arc<busbar_kernel::persistence::facade::CoreStore>,
    card: &busbar_kernel::config::rate_card::RateCardFields,
) -> &'static RootHistory {
    let holder: &'static RootHistory = Box::leak(Box::default());
    holder.keep_in_store(core, 7).unwrap();
    holder.rate_card_applied(card, "fixture boot");
    holder.boot_in_store(None).await.unwrap();
    holder
        .rate_card_store()
        .unwrap()
        .stop_background()
        .await
        .unwrap();
    holder
}
fn earned(holder: &RootHistory, lane: &str, at: u64) -> u64 {
    let price = holder
        .history()
        .expect("a history")
        .current()
        .rate_card_at(at)
        .and_then(|(_, card)| card.lane_rates(lane).map(|r| r.nanos_per_unit("input")))
        .expect("a card prices the lane");
    1_000_000 * price
}

fn figures(holder: &RootHistory) -> (u64, u64) {
    (
        earned(holder, FLAT_LANE, EARNED_A) + earned(holder, FLAT_LANE, EARNED_B),
        earned(holder, PLANE_LANE, EARNED_A) + earned(holder, PLANE_LANE, EARNED_B),
    )
}

fn usage_row_micros(holder: &RootHistory, priced_from_ms: u64, input: u64) -> i64 {
    let history = holder.history().expect("a resolved history");
    let live = history
        .current()
        .rate_card_at(u64::MAX)
        .map(|(_, card)| card.clone())
        .expect("a head card");
    let cost = busbar_kernel::cost::CostBasis::resolve_parts(
        Some(&std::collections::BTreeMap::from([(
            FLAT_LANE.to_string(),
            busbar_kernel::config::RateEntryCfg::of([
                (busbar_contract::test_units::UNIT_INPUT, 1000),
                (busbar_contract::test_units::UNIT_OUTPUT, 0),
                (busbar_contract::test_units::UNIT_CACHE_READ, 0),
                (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
            ]),
        )])),
        0,
        &std::collections::BTreeMap::new(),
    );
    use busbar_core_admin::v1::service::read_path_money as invoice;
    invoice::derive_spend_micros_row_at_rate_card(
        &history.current(),
        priced_from_ms,
        &live,
        &cost,
        FLAT_LANE,
        &invoice::UsageBreakdown {
            requests: 0,
            spend_micros: 0,
            classes: std::collections::BTreeMap::from([(
                busbar_contract::test_units::UNIT_INPUT.to_string(),
                invoice::ClassUsage {
                    count: input.into(),
                    cost: 0,
                },
            )]),
        },
    )
    .expect("the row prices")
}

fn flat_price_at(holder: &RootHistory, at: u64) -> Option<u64> {
    holder
        .history()
        .expect("a history")
        .current()
        .rate_card_at(at)
        .and_then(|(_, card)| {
            card.lane_rates(FLAT_LANE)
                .map(|r| r.nanos_per_unit("input"))
        })
}

#[tokio::test]
async fn a_restart_prices_every_posting_at_the_card_in_force_when_it_arrived() {
    let core = crate::root::real_store::core().await;
    seed_price(&core, fields_at(3.0), BOOT_A).await;
    seed_price(&core, fields_at(5.0), APPLIED_B).await;
    let holder = price_holder(core.clone(), &fields_at(5.0)).await;
    let before = figures(holder);
    assert_eq!(before, (8_000_000_000, 16_000_000_000));
    let restarted = price_holder(core.clone(), &fields_at(5.0)).await;
    assert_eq!(figures(restarted), before);
    assert_eq!(restarted.len(), 2, "unchanged restart appends no price");
    assert_eq!(
        (
            usage_row_micros(restarted, 0, 1_000_000),
            usage_row_micros(restarted, APPLIED_B, 1_000_000)
        ),
        (3_000_000, 5_000_000)
    );
    seed_price(&core, fields_at(7.0), REBOOT_CHANGED).await;
    let changed = price_holder(core, &fields_at(7.0)).await;
    assert_eq!(
        figures(changed),
        before,
        "historical earnings stay dated after a new configuration"
    );
    assert_eq!(changed.len(), 3);
    assert_eq!(earned(changed, FLAT_LANE, REBOOT_CHANGED), 7_000_000_000);
    assert_eq!(earned(changed, PLANE_LANE, REBOOT_CHANGED), 14_000_000_000);
}
#[tokio::test]
async fn a_restart_after_store_chunks_prices_every_posting_at_the_card_in_force_when_it_arrived() {
    let core = crate::root::real_store::core().await;
    let mut large = fields_at(3.0);
    let rates = large.rate_card.as_mut().unwrap();
    let entry = rates[FLAT_LANE].clone();
    for n in 0..64 {
        rates.insert(format!("large-card-lane-{n}"), entry.clone());
    }
    assert!(
        large.to_bytes().len() > 4096,
        "accepted price payload crosses the retired fixed record limit"
    );
    seed_price(&core, large.clone(), BOOT_A).await;
    seed_price(&core, fields_at(5.0), APPLIED_B).await;
    let holder = price_holder(core.clone(), &fields_at(5.0)).await;
    let restarted = price_holder(core, &fields_at(5.0)).await;
    assert_eq!(figures(restarted), figures(holder));
    assert_eq!(
        restarted.rate_card_store().unwrap().entries()[0].rate_card,
        large
    );
    assert_eq!(restarted.len(), 2, "both eras survive native persistence");
}
#[tokio::test]
async fn a_rate_apply_the_journal_refuses_leaves_the_card_in_force_unchanged() {
    let (core, faults) = native_price_backend().await;
    let holder = price_holder(core, &fields_at(3.0)).await;
    faults
        .refuse
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let store = holder.rate_card_store().unwrap();
    assert!(store
        .prepare(&fields_at(5.0), "refused change")
        .await
        .is_err());
    assert_eq!(holder.len(), 1);
    assert_eq!(flat_price_at(holder, EARNED_B), Some(3_000));
    assert!(
        store.pending().is_some(),
        "the original refuses publication while retaining its owner"
    );
}
#[tokio::test]
async fn a_rate_card_the_log_owes_after_a_failed_roll_is_not_published_while_unconfirmed() {
    let (core, faults) = native_price_backend().await;
    let holder = price_holder(core, &fields_at(3.0)).await;
    faults
        .unknown_after
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let store = holder.rate_card_store().unwrap();
    assert!(store
        .prepare(&fields_at(5.0), "lost native reply")
        .await
        .is_err());
    let original = store.pending().unwrap();
    assert_eq!(holder.len(), 1);
    assert_eq!(flat_price_at(holder, EARNED_B), Some(3_000));
    let prepared = store
        .prepare_recovery(&fields_at(5.0), "exact recovery")
        .await
        .unwrap();
    let key = prepared.confirm_activation().await.unwrap().commit();
    assert_eq!(key, original, "recovery publishes the retained candidate");
    assert_eq!(holder.len(), 2);
    assert!(store.pending().is_none());
}
#[tokio::test]
async fn a_rate_apply_before_the_book_is_bound_is_refused() {
    let holder = RootHistory::default();
    let card = fields_at(3.0);
    let rates = card.rates();
    assert!(matches!(
        holder.apply_rates(&rates.raw(), BOOT_A),
        Err(PriceTableRefused::Unbound)
    ));
    assert_eq!(holder.len(), 0);
    holder
        .keep_in_store(crate::root::real_store::core().await, 7)
        .unwrap();
    holder.rate_card_applied(&card, "boot");
    holder.boot_in_store(None).await.unwrap();
    holder
        .rate_card_store()
        .unwrap()
        .prepare(&fields_at(5.0), "bound change")
        .await
        .unwrap()
        .confirm_activation()
        .await
        .unwrap()
        .commit();
    assert_eq!(holder.len(), 2);
    holder
        .rate_card_store()
        .unwrap()
        .stop_background()
        .await
        .unwrap();
}
#[tokio::test]
async fn no_data_dir_or_no_arming_keeps_the_boot_card_and_journals_nothing() {
    let holder = price_holder(crate::root::real_store::core().await, &fields_at(3.0)).await;
    assert_eq!(holder.len(), 1);
    assert_eq!(
        holder.rate_card_store().unwrap().entries().len(),
        1,
        "canonical prices require no disk or separate node journal"
    );
}
#[test]
fn an_applied_card_round_trips_the_journal_as_the_same_card_on_every_plane() {
    let lanes = lanes_at(3.0);
    let fees = plane_fees();
    let units = [("gpt".to_string(), "search_units".to_string(), 2_000)];
    let raw = busbar_kernel::rate_apply::RawRates {
        lanes: &lanes,
        units: &units,
        flat_minor: 4,
        present: true,
        plane_fees: &fees,
    };
    let card = super::rate_card_from_raw(&raw);
    let applied = super::PriceTableApplied {
        effective_from: APPLIED_B,
        appended_at: APPLIED_B,
        policy_epoch: 3,
        form: super::PriceTableForm::of(&raw, &card),
    };
    let read = super::PriceTableApplied::from_body(&applied.body()).expect("the body reads back");
    assert_eq!(read, applied);
    let rebuilt = read.form.rate_card();
    let fee_lane = busbar_kernel_ledger::cost::plane_fee_lane(PLANE);
    for lane in [
        FLAT_LANE,
        PLANE_LANE,
        "other",
        "planex\u{1f}other",
        fee_lane.as_str(),
    ] {
        assert_eq!(
            rebuilt.lane_unpriced(lane),
            card.lane_unpriced(lane),
            "{lane}"
        );
        for class in [
            "input",
            "output",
            "cache_read",
            "cache_write",
            "search_units",
        ] {
            let of = |c: &busbar_kernel_ledger::cost::RateCard| {
                c.lane_rates(lane)
                    .map(|r| (r.nanos_per_unit(class), r.class_priced(class)))
            };
            assert_eq!(of(&rebuilt), of(&card), "{lane} {class}");
        }
        for class in ["per_request", "per_session"] {
            assert_eq!(
                rebuilt.plane_lane(lane).0.fee_of(class),
                card.plane_lane(lane).0.fee_of(class),
                "{lane} {class}"
            );
        }
    }
    assert_eq!(rebuilt.fee(), card.fee());
    assert_eq!(rebuilt.pricing_enabled(), card.pricing_enabled());
    assert!(
        super::PriceTableApplied::from_body(b"not a card").is_none(),
        "another Policy record is not read as a card"
    );

    let absent = busbar_kernel::rate_apply::RawRates {
        lanes: &[],
        units: &[],
        flat_minor: 9,
        present: false,
        plane_fees: &fees,
    };
    let card = super::rate_card_from_raw(&absent);
    let rebuilt = super::PriceTableForm::of(&absent, &card).rate_card();
    assert!(!rebuilt.pricing_enabled());
    assert_eq!(rebuilt.fee(), 9);
    assert_eq!(
        rebuilt.plane_lane(&fee_lane).0.fee_of("per_session"),
        Some(11)
    );
}

async fn correct_opening(holder: &RootHistory) {
    holder
        .amend(
            &super::Correction {
                effective_from: 0,
                effective_until: Some(86_400_000),
                appended_at: 20_000,
                author: busbar_kernel_ledger::cost::Author::Amend {
                    reason_hash: [9; 32],
                },
                cells: vec![(
                    busbar_kernel_ledger::cost::LaneClass::new(FLAT_LANE, "input"),
                    4_000,
                )],
                fee: None,
                fee_plane: None,
            },
            |_, _| Ok::<(), ()>(()),
        )
        .await
        .unwrap();
}
#[tokio::test]
async fn a_back_dated_correction_survives_a_restart() {
    native_correction_restart().await;
}
async fn native_correction_restart() {
    let core = crate::root::real_store::core().await;
    seed_price(&core, fields_at(3.0), BOOT_A).await;
    let holder = price_holder(core.clone(), &fields_at(3.0)).await;
    correct_opening(holder).await;
    let live = holder.history().unwrap();
    let restarted = price_holder(core, &fields_at(3.0)).await;
    assert_eq!(earned(restarted, FLAT_LANE, EARNED_A), 4_000_000_000);
    assert_eq!(
        earned(restarted, FLAT_LANE, 86_400_000 + EARNED_B),
        3_000_000_000
    );
    assert_eq!(restarted.len(), 2);
    let entry = restarted.history().unwrap();
    let current = entry.current();
    let amended = current.entry_at(EARNED_A).unwrap();
    assert_eq!(amended.effective_until(), Some(86_400_000));
    assert_eq!(
        amended.rate_card().digest(),
        live.current()
            .entry_at(EARNED_A)
            .unwrap()
            .rate_card()
            .digest()
    );
}
#[tokio::test]
async fn a_store_amendment_replays_the_sealed_card_and_projects_exact_sparse_rates() {
    use busbar_kernel::config::{rate_card::RateCardFields, RateEntryCfg};
    use busbar_kernel_ledger::cost::{Author, ClassPrice, LaneClass};
    use std::collections::BTreeMap;

    let (core, _) = native_price_backend().await;
    // Every rate is a unit under its name (1.6.0): the flat lane states its write rate itself and
    // leaves `output` unpriced.
    let boot = RateCardFields {
        rate_card: Some(BTreeMap::from([(
            FLAT_LANE.into(),
            RateEntryCfg::of([
                ("input", 3_250),
                ("cache_read", 125),
                ("cache_write", 3_250),
                ("search_units", 743),
            ]),
        )])),
        plane_rate_cards: BTreeMap::from([(
            PLANE.into(),
            BTreeMap::from([(
                "search".into(),
                RateEntryCfg::of([("input", 123), ("search_units", 2_000)]),
            )]),
        )]),
        ..Default::default()
    };
    let holder = price_holder(core.clone(), &boot).await;
    let large = (1_u64 << 53) + 1;
    let mut sealed_digest = None;
    holder
        .amend(
            &Correction {
                effective_from: 0,
                effective_until: Some(86_400_000),
                appended_at: 20_000,
                author: Author::Amend {
                    reason_hash: [9; 32],
                },
                cells: vec![
                    (LaneClass::new(FLAT_LANE, "input"), large),
                    (LaneClass::new(PLANE_LANE, "input"), large),
                    (LaneClass::new(PLANE_LANE, "search_units"), u64::MAX),
                ],
                fee: None,
                fee_plane: None,
            },
            |card, _| {
                sealed_digest = Some(card.digest());
                Ok::<(), ()>(())
            },
        )
        .await
        .unwrap();

    let restarted = price_holder(core, &boot).await;
    for holder in [holder, restarted] {
        let history = holder.history().unwrap();
        let view = history.current();
        let amended = view.entry_at(EARNED_A).unwrap().rate_card();
        assert_eq!(Some(amended.digest()), sealed_digest);
        for (lane, class, expected) in [
            (FLAT_LANE, "input", ClassPrice::Nanos(large)),
            (FLAT_LANE, "output", ClassPrice::Unpriced),
            (FLAT_LANE, "cache_read", ClassPrice::Nanos(125)),
            (FLAT_LANE, "cache_write", ClassPrice::Nanos(3_250)),
            (FLAT_LANE, "search_units", ClassPrice::Nanos(743)),
            (PLANE_LANE, "input", ClassPrice::Nanos(large)),
            (PLANE_LANE, "search_units", ClassPrice::Nanos(u64::MAX)),
            (PLANE_LANE, "cache_write", ClassPrice::Unpriced),
        ] {
            assert_eq!(
                amended.lane_pricing(lane).class_price(class),
                expected,
                "{lane} {class}"
            );
        }
    }

    let snapshot = restarted.rate_card_store().unwrap().stored().await.unwrap();
    let rows = busbar_core_admin::v1::rate_history::entries(&snapshot);
    let amendment = rows.iter().find(|entry| entry.author == "amend").unwrap();
    let card = &amendment.rate_card;
    let flat = card.cards.iter().find(|card| card.plane.is_none()).unwrap();
    let plane = card
        .cards
        .iter()
        .find(|card| card.plane.as_deref() == Some(PLANE))
        .unwrap();
    let sparse = plane
        .lanes
        .iter()
        .find(|lane| lane.rate_card_lane == PLANE_LANE)
        .unwrap();
    for (lane, expected) in [
        (
            &flat.lanes[0],
            vec![
                ("cache_read", "0.125", Some("125")),
                ("cache_write", "3.25", Some("3250")),
                ("input", "9007199254740.993", Some("9007199254740993")),
                ("search_units", "0.743", Some("743")),
            ],
        ),
        (
            sparse,
            vec![
                ("input", "9007199254740.993", Some("9007199254740993")),
                (
                    "search_units",
                    "18446744073709551.615",
                    Some("18446744073709551615"),
                ),
            ],
        ),
    ] {
        let rates: Vec<_> = lane
            .rates
            .iter()
            .map(|rate| {
                (
                    rate.class.as_str(),
                    rate.micro_per_unit.as_str(),
                    rate.nanos_per_unit.as_deref(),
                )
            })
            .collect();
        assert_eq!(rates, expected, "{}", lane.rate_card_lane);
    }
}

#[test]
fn a_restore_whose_prefix_lacks_the_corrections_base_refuses_it() {
    let (history, correction, _) = keyed_correction_fixture();
    assert!(matches!(
        correction.rebuild_over(
            &history,
            super::CorrectionBase::Key {
                key: busbar_kernel_ledger::cost::EntryKey::new(999, [8; 8], 0),
                rate_card_digest: [0; 32]
            }
        ),
        Err(super::BaseMismatch::MissingBase)
    ));
}
#[test]
fn a_restore_whose_base_digest_differs_refuses_the_correction() {
    let (history, correction, key) = keyed_correction_fixture();
    assert!(matches!(
        correction.rebuild_over(
            &history,
            super::CorrectionBase::Key {
                key,
                rate_card_digest: [5; 32]
            }
        ),
        Err(super::BaseMismatch::BaseDigest)
    ));
}
#[test]
fn a_restore_over_the_sealed_base_rebuilds_the_identical_card() {
    let (history, correction, key) = keyed_correction_fixture();
    let (base, draft) = correction.draft_over(history.current()).unwrap();
    assert_eq!(
        correction
            .rebuild_over(&history, base)
            .unwrap()
            .rate_card
            .digest(),
        draft.rate_card.digest()
    );
    assert_eq!(history.entry(&key).unwrap().key(), key);
}
#[test]
fn applying_rates_registers_the_classes_a_unit_may_report() {
    let fees = plane_fees();
    let lanes = lanes_at(1.0);
    let _ = RootHistory::default().apply_rates(
        &busbar_kernel::rate_apply::RawRates {
            lanes: &lanes,
            units: &[(
                "gpt".to_string(),
                "configured_open_units".to_string(),
                2_000,
            )],
            flat_minor: 0,
            present: false,
            plane_fees: &fees,
        },
        0,
    );
    for class in busbar_contract::test_units::RESERVED_UNITS {
        assert!(
            busbar_kernel::Registration::resolve(class).is_some(),
            "{class}"
        );
    }
    assert!(busbar_kernel::Registration::resolve("configured_open_units").is_some());
    assert_eq!(
        busbar_kernel::Registration::resolve("a_class_nobody_declared_or_configured"),
        None
    );
}

#[tokio::test]
async fn a_back_dated_correction_survives_a_restart_over_the_store() {
    native_correction_restart().await;
}
#[tokio::test]
async fn a_stored_chain_that_does_not_verify_never_disarms_the_card_journal() {
    let (core, faults) = native_price_backend().await;
    let holder = price_holder(core.clone(), &fields_at(3.0)).await;
    assert_eq!(holder.len(), 1);
    faults
        .corrupt_read
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let restarted = RootHistory::default();
    restarted.keep_in_store(core, 7).unwrap();
    restarted.rate_card_applied(&fields_at(3.0), "restart");
    assert!(
        restarted.boot_in_store(None).await.is_err(),
        "malformed canonical price facts must refuse boot"
    );
    assert!(restarted.keeps_store());
    assert!(
        restarted.rate_card_store().is_none(),
        "unverified canonical history is not published"
    );
}
#[tokio::test]
async fn store_card_history_ignores_absent_and_unusable_data_directories_without_writing_files() {
    let scratch = std::env::temp_dir().join(format!(
        "native-price-files-{}-{}",
        std::process::id(),
        busbar_kernel::door::op_id().counter()
    ));
    std::fs::create_dir(&scratch).unwrap();
    let blocked = scratch.join("a-file-not-a-directory");
    std::fs::write(&blocked, b"unchanged fixture").unwrap();
    let core = crate::root::real_store::core().await;
    for _ in 0..2 {
        let holder = price_holder(core.clone(), &fields_at(3.0)).await;
        holder
            .rate_card_store()
            .unwrap()
            .prepare(&fields_at(5.0), "configuration change")
            .await
            .unwrap()
            .confirm_activation()
            .await
            .unwrap()
            .commit();
        assert_eq!(std::fs::read(&blocked).unwrap(), b"unchanged fixture");
        assert_eq!(
            std::fs::read_dir(&scratch).unwrap().count(),
            1,
            "canonical price persistence creates no local files"
        );
    }
    std::fs::remove_dir_all(scratch).unwrap();
}
#[tokio::test]
async fn a_store_amendment_keeps_its_pinned_base_and_calls_the_store_outside_the_global_money_lock()
{
    let (core, faults) = native_price_backend().await;
    let boot = fields_at(3.0);
    let holder = price_holder(core, &boot).await;
    let store = holder.rate_card_store().unwrap();
    let base = store.own().unwrap().0;
    let mut changed = boot.clone();
    changed.per_request_fee = 5;
    let confirmed = store
        .prepare(&changed, "configuration changes during seal")
        .await
        .unwrap()
        .confirm_activation()
        .await
        .unwrap();
    *faults.on_commit.lock().unwrap() = Some(Box::new(move || {
        assert!(
            holder.applying.try_lock().is_ok(),
            "no global money lock crosses native persistence"
        )
    }));
    holder
        .amend_by(
            &super::Correction {
                effective_from: 0,
                effective_until: Some(86_400_000),
                appended_at: 20_000,
                author: busbar_kernel_ledger::cost::Author::Amend {
                    reason_hash: [9; 32],
                },
                cells: Vec::new(),
                fee: Some(7),
                fee_plane: None,
            },
            "admin correcting pinned opening",
            |_, _| {
                assert!(holder.applying.try_lock().is_ok());
                confirmed.commit();
                Ok::<(), ()>(())
            },
        )
        .await
        .unwrap();
    let amendment = store
        .entries()
        .into_iter()
        .find(|entry| {
            matches!(
                entry.author,
                busbar_kernel::governance::persistence::prices::EntryAuthor::Amend { .. }
            )
        })
        .unwrap();
    assert_eq!(amendment.base, Some(base));
    assert_eq!(amendment.rate_card.per_request_fee, 7);
    assert_eq!(store.own().unwrap().1, changed);
}

fn keyed_correction_fixture() -> (
    busbar_kernel_ledger::cost::History,
    super::Correction,
    busbar_kernel_ledger::cost::EntryKey,
) {
    use busbar_kernel_ledger::cost::{Author, EntryKey, History, PriceEntryDraft, RateCard};
    let key = EntryKey::new(100, [9; 8], 0);
    let mut history = History::new();
    history.insert(
        key,
        PriceEntryDraft {
            effective_from: 0,
            effective_until: None,
            rate_card: RateCard::absent(3),
            appended_at: 100,
            author: Author::Opening,
        },
    );
    let correction = super::Correction {
        effective_from: 0,
        effective_until: Some(100),
        appended_at: 300,
        author: Author::Amend {
            reason_hash: [7; 32],
        },
        cells: Vec::new(),
        fee: Some(9),
        fee_plane: None,
    };
    (history, correction, key)
}

#[test]
fn correction_keys_and_pinned_boundaries_survive_a_late_lower_peer_key() {
    use busbar_kernel_ledger::cost::{Author, EntryKey, PriceEntryDraft, RateCard};
    let (mut history, correction, key) = keyed_correction_fixture();
    let (sealed, expected) = correction
        .draft_over(history.current())
        .expect("a sole base");
    let peer = EntryKey::new(100, [1; 8], 0);
    history.insert(
        peer,
        PriceEntryDraft {
            effective_from: 0,
            effective_until: None,
            rate_card: RateCard::absent(77),
            appended_at: 100,
            author: Author::Opening,
        },
    );
    assert_eq!(
        history.entry(&key).unwrap().seq(),
        busbar_kernel_ledger::cost::HistorySeq(1)
    );
    assert_eq!(
        correction
            .rebuild_over(&history, sealed)
            .unwrap()
            .rate_card
            .digest(),
        expected.rate_card.digest()
    );
    let pin = PinnedHistory {
        history: Arc::new(history),
        at: key,
    };
    assert_eq!(pin.seq(), key);
    assert_eq!(pin.view().rate_card_at(1).unwrap().0, key);
    assert_eq!(pin.view_at(EntryKey::new(999, [9; 8], 9)).seq(), Some(key));
}

#[test]
fn correction_rebuild_refuses_unknown_keys_digest_mismatches_and_ordinary_legacy_lookup() {
    use busbar_kernel_ledger::cost::{EntryKey, HistorySeq};
    let (history, correction, key) = keyed_correction_fixture();
    let digest = history.entry(&key).unwrap().rate_card().digest();
    for missing in [EntryKey([0; 20]), EntryKey::new(999, [9; 8], 9)] {
        assert!(matches!(
            correction.rebuild_over(
                &history,
                super::CorrectionBase::Key {
                    key: missing,
                    rate_card_digest: digest
                }
            ),
            Err(super::BaseMismatch::MissingBase)
        ));
    }
    assert!(matches!(
        correction.rebuild_over(
            &history,
            super::CorrectionBase::Key {
                key,
                rate_card_digest: [5; 32]
            }
        ),
        Err(super::BaseMismatch::BaseDigest)
    ));
    let legacy = super::CorrectionBase::LegacyOrdinal {
        seq: HistorySeq(0),
        rate_card_digest: digest,
    };
    assert!(matches!(
        correction.rebuild_over(&history, legacy),
        Err(super::BaseMismatch::MissingBase)
    ));
    assert!(correction
        .rebuild_from_original_chain(&history, legacy, &[Some(key)])
        .is_ok());
    assert!(matches!(
        correction.rebuild_from_original_chain(&history, legacy, &[None, Some(key)]),
        Err(super::BaseMismatch::MissingBase)
    ));
}

#[test]
fn legacy_correction_replay_uses_original_identity_and_checks_the_original_sole_base() {
    use busbar_kernel_ledger::cost::{Author, EntryKey, HistorySeq, PriceEntryDraft, RateCard};
    let (mut history, correction, key) = keyed_correction_fixture();
    let legacy = super::CorrectionBase::LegacyOrdinal {
        seq: HistorySeq(0),
        rate_card_digest: history.entry(&key).unwrap().rate_card().digest(),
    };
    let draft = |fee| PriceEntryDraft {
        effective_from: 0,
        effective_until: None,
        rate_card: RateCard::absent(fee),
        appended_at: 100,
        author: Author::Opening,
    };
    history.insert(EntryKey::new(100, [1; 8], 0), draft(77));
    assert_eq!(
        correction
            .rebuild_from_original_chain(&history, legacy, &[Some(key)])
            .unwrap()
            .0,
        key
    );
    let higher = EntryKey::new(200, [3; 8], 0);
    history.insert(higher, draft(88));
    assert!(
        matches!(correction.rebuild_from_original_chain(&history, legacy, &[Some(key)]), Err(super::BaseMismatch::OtherBase(Some(found))) if found == higher)
    );
}

#[test]
fn an_actual_known_zero_opening_key_is_not_an_unattached_card_sentinel() {
    use busbar_kernel_ledger::cost::{Author, EntryKey, History, PriceEntryDraft, RateCard};
    let (_, correction, _) = keyed_correction_fixture();
    let mut history = History::new();
    history.append(PriceEntryDraft {
        effective_from: 0,
        effective_until: None,
        rate_card: RateCard::absent(3),
        appended_at: 0,
        author: Author::Opening,
    });
    let (sealed, _) = correction.draft_over(history.current()).unwrap();
    assert!(matches!(sealed, super::CorrectionBase::Key { key, .. } if key == EntryKey([0; 20])));
    assert!(correction.rebuild_over(&history, sealed).is_ok());
}

struct NativePriceFaults {
    inner: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    refuse: std::sync::atomic::AtomicBool,
    unknown_after: std::sync::atomic::AtomicBool,
    corrupt_read: std::sync::atomic::AtomicBool,
    on_commit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}
impl busbar_contract::persistence::PersistenceBackend for NativePriceFaults {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.inner.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        Box::pin(async move {
            let corrupt = self.corrupt_read.load(std::sync::atomic::Ordering::SeqCst);
            let indexes: Vec<_> = request
                .addresses
                .iter()
                .enumerate()
                .filter(|(_, a)| {
                    a.namespace == busbar_kernel::governance::persistence::prices::PRICES.0
                        && a.key.first() == Some(&b'E')
                })
                .map(|(i, _)| i)
                .collect();
            let mut result = self.inner.read(request).await?;
            if corrupt {
                if let busbar_contract::persistence::ReadResult::Values { values, .. } = &mut result
                {
                    for i in indexes {
                        if values[i].is_some() {
                            values[i] = Some(busbar_contract::Secret::new(
                                b"malformed native price entry".to_vec(),
                            ));
                        }
                    }
                }
            }
            Ok(result)
        })
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        Box::pin(async move {
            let mut page = self.inner.scan(request).await?;
            if self.corrupt_read.load(std::sync::atomic::Ordering::SeqCst) {
                for (address, value) in &mut page.rows {
                    if address.namespace == busbar_kernel::governance::persistence::prices::PRICES.0
                        && address.key.first() == Some(&b'E')
                    {
                        *value =
                            busbar_contract::Secret::new(b"malformed native price entry".to_vec());
                    }
                }
            }
            Ok(page)
        })
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.inner.clock(dataset)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        Box::pin(async move {
            let price = candidate.candidate().mutations.iter().any(|m| matches!(m, busbar_contract::persistence::Mutation::Put {address,..} if address.namespace == busbar_kernel::governance::persistence::prices::PRICES.0));
            if price {
                let callback = self.on_commit.lock().unwrap().take();
                if let Some(callback) = callback {
                    callback();
                }
                if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(busbar_contract::persistence::Failure::Refused);
                }
            }
            let result = self.inner.commit(candidate, key).await;
            if price
                && result.is_ok()
                && self
                    .unknown_after
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(busbar_contract::persistence::Failure::Unknown);
            }
            result
        })
    }
}
async fn native_price_backend() -> (
    Arc<busbar_kernel::persistence::facade::CoreStore>,
    Arc<NativePriceFaults>,
) {
    let backend = Arc::new(NativePriceFaults {
        inner: crate::root::real_store::native_backend().await,
        refuse: false.into(),
        unknown_after: false.into(),
        corrupt_read: false.into(),
        on_commit: Mutex::new(None),
    });
    (
        crate::root::real_store::core_over(backend.clone()).await,
        backend,
    )
}

/// `register_classes` interns every unit a lane prices (a rate the card cannot hold included: a
/// hit on it must still resolve its class to refuse it) and every cell set over the lanes, by the
/// names the configuration gave them. R-final-rates: the fixed list of the four 1.5.5 rate fields
/// is retired, so the classes are a lane's own, never a list core holds.
#[test]
fn every_unit_a_lane_prices_and_every_cell_over_the_lanes_is_registered() {
    let lanes = [(
        "lane_a".to_string(),
        busbar_contract::billing::ClassRates::from_pairs([
            ("widget_points", Some(1_000)),
            ("widget_shards", None),
        ]),
    )];
    let units = [("lane_a".to_string(), "widgets".to_string(), 7_000)];
    let no_fees = busbar_kernel::config::PlaneFeesMap::new();
    super::register_classes(&busbar_kernel::rate_apply::RawRates {
        lanes: &lanes,
        units: &units,
        flat_minor: 0,
        present: true,
        plane_fees: &no_fees,
    });
    for class in ["widget_points", "widget_shards", "widgets"] {
        assert!(
            busbar_kernel::Registration::resolve(class).is_some(),
            "{class} is registered"
        );
    }
}

/// A signed correction kept in the store lands where the lane prices the unit: every unit of a lane
/// is priced under `units`, so the corrected cell is its `units` rate and the stored card every node
/// and every restart loads prices the corrected figure, as the in-memory draft did (27be81592a fixed
/// this for a lane that priced its token classes under `units` beside the 1.5.5 fields; those fields
/// are retired, so every cell takes this path).
#[test]
fn a_correction_of_a_units_lane_lands_where_the_lane_prices_it() {
    use busbar_contract::test_units::{UNIT_INPUT, UNIT_OUTPUT};
    use busbar_kernel::config::rate_card::RateCardFields;
    use busbar_kernel_ledger::cost::LaneClass;
    const WIDGETS: &str = "widgets";
    let lane = busbar_kernel::config::RateEntryCfg::of([
        (UNIT_INPUT, 1_000),
        (UNIT_OUTPUT, 4_000),
        (WIDGETS, 7_000),
    ]);
    let mut corrected = RateCardFields {
        rate_card: Some(std::collections::BTreeMap::from([(
            "gpt".to_string(),
            lane,
        )])),
        ..RateCardFields::default()
    };
    cells_onto(
        &mut corrected,
        &[
            (LaneClass::new("gpt", UNIT_INPUT), 2_500),
            (LaneClass::new("gpt", WIDGETS), 9_000),
        ],
    );
    let card = crate::root::rate_card_history::rate_card_of(&corrected);
    let rates = card.lane_rates("gpt").expect("the lane is named");
    assert!(rates.class_priced(UNIT_INPUT));
    assert_eq!(
        rates.nanos_per_unit(UNIT_INPUT),
        2_500,
        "the stored card prices the corrected figure"
    );
    assert_eq!(
        rates.nanos_per_unit(WIDGETS),
        9_000,
        "any unit the lane prices takes its correction the same way"
    );
    assert_eq!(
        rates.nanos_per_unit(UNIT_OUTPUT),
        4_000,
        "a unit the correction does not name keeps its rate"
    );
    let composed = corrected.composed().expect("the card stays present");
    let entry = &composed["gpt"];
    assert_eq!(
        entry.units.len(),
        3,
        "the correction writes no other key: {entry:?}"
    );
}

// SUMSNAP: a sum's price in a stored rate-history entry is a fact of that entry. Spend is always
// derived (counts x the card in force when they were earned), so a card rebuilt from the store
// must price a sum by the members it was applied with, never by the sums installed at rebuild
// time (boot, a new node, re-pricing past rows): a later plane image that declares a sum
// differently would otherwise silently change past spend, and every budget judged on it.

/// A made-up plane's sum, as an admitted image would declare it.
fn sumsnap_sum(
    plane: &str,
    name: &str,
    classes: &[&str],
) -> busbar_kernel::governance::units::UnitSum {
    busbar_kernel::governance::units::UnitSum {
        name: name.into(),
        plane: plane.into(),
        fallback: false,
        classes: classes
            .iter()
            .map(|class| Box::<str>::from(*class))
            .collect(),
    }
}

/// A card pricing `unit` on `plane`'s lane `m`, as written.
fn sumsnap_card(
    plane: &str,
    unit: &str,
    nanos: u64,
) -> busbar_kernel::config::rate_card::RateCardFields {
    busbar_kernel::config::rate_card::RateCardFields {
        plane_rate_cards: std::collections::BTreeMap::from([(
            plane.to_string(),
            std::collections::BTreeMap::from([(
                "m".to_string(),
                busbar_kernel::config::RateEntryCfg::of([(unit, nanos)]),
            )]),
        )]),
        ..busbar_kernel::config::rate_card::RateCardFields::default()
    }
}

/// The spend of `usage` on `lane`, in nano-units: each class's count times its rate on `card`; an
/// unpriced class costs nothing.
fn sumsnap_spend(
    card: &busbar_kernel_ledger::cost::RateCard,
    lane: &str,
    usage: &[(&str, u64)],
) -> u64 {
    usage
        .iter()
        .map(
            |(class, count)| match card.lane_pricing(lane).class_price(class) {
                busbar_kernel_ledger::cost::ClassPrice::Nanos(nanos) => nanos * count,
                _ => 0,
            },
        )
        .sum()
}

/// The spend of `usage` on `lane` earned at `at`, priced from `holder`'s stored history.
fn sumsnap_spend_at(holder: &RootHistory, lane: &str, at: u64, usage: &[(&str, u64)]) -> u64 {
    let history = holder.history().expect("a history");
    let view = history.current();
    let (_, card) = view.rate_card_at(at).expect("a card covers the instant");
    sumsnap_spend(card, lane, usage)
}

/// The units the stored entries' lane `m` of `plane` names, as written.
fn sumsnap_written(holder: &RootHistory, plane: &str) -> Vec<Vec<String>> {
    holder
        .rate_card_store()
        .expect("the history is kept in the store")
        .entries()
        .iter()
        .map(|entry| {
            entry.rate_card.plane_rate_cards[plane]["m"]
                .units
                .keys()
                .cloned()
                .collect()
        })
        .collect()
}

#[tokio::test]
async fn a_sum_a_later_image_declares_never_reprices_a_stored_entry() {
    const PLANE: &str = "sumsnap_late";
    let lane = format!("{PLANE}\u{1f}m");
    let card = sumsnap_card(PLANE, "sumsnap_pack", 3);
    let usage = [
        ("sumsnap_pack", 10),
        ("sumsnap_widgets", 100),
        ("sumsnap_gadgets", 1_000),
    ];
    let core = crate::root::real_store::core().await;
    // Applied while the plane declares no sum of that name: the unit is the class it ledgers.
    let holder = price_holder(core.clone(), &card).await;
    let before = sumsnap_spend_at(holder, &lane, 1, &usage);
    assert_eq!(before, 30, "the class is priced as written");
    // A later image of the plane declares a sum under the name the stored entry priced.
    busbar_kernel::governance::units::install_unit_sums(vec![sumsnap_sum(
        PLANE,
        "sumsnap_pack",
        &["sumsnap_widgets", "sumsnap_gadgets"],
    )])
    .expect("the later image's sum installs");
    // The node restarts on the same configuration and rebuilds its history from the store.
    let restarted = price_holder(core, &card).await;
    assert_eq!(
        sumsnap_spend_at(restarted, &lane, 1, &usage),
        before,
        "usage earned under the stored entry is priced by what that entry priced, not by a sum \
         a later image declares"
    );
    for written in sumsnap_written(restarted, PLANE) {
        assert_eq!(
            written,
            ["sumsnap_pack"],
            "the entry keeps the unit as written"
        );
    }
}

#[tokio::test]
async fn a_stored_sum_entry_prices_its_recorded_members_whatever_sum_is_installed_now() {
    // The recording plane's sum, and the same name declared with other members: in one process
    // the registry refuses changing a (plane, name), so the later declaration is the second
    // plane's, and the stored entry is read back under that plane's identity, byte for byte.
    const RECORDED: &str = "sumsnap_then";
    const LATER: &str = "sumsnap_now";
    busbar_kernel::governance::units::install_unit_sums(vec![
        sumsnap_sum(
            RECORDED,
            "sumsnap_bundle",
            &["sumsnap_widgets", "sumsnap_gadgets"],
        ),
        sumsnap_sum(LATER, "sumsnap_bundle", &["sumsnap_sprockets"]),
    ])
    .expect("both planes' sums install");
    let card = sumsnap_card(RECORDED, "sumsnap_bundle", 7);
    let usage = [
        ("sumsnap_widgets", 10),
        ("sumsnap_gadgets", 100),
        ("sumsnap_sprockets", 1_000),
    ];
    let core = crate::root::real_store::core().await;
    let holder = price_holder(core, &card).await;
    let before = sumsnap_spend_at(holder, &format!("{RECORDED}\u{1f}m"), 1, &usage);
    assert_eq!(before, 770, "the sum prices its members at the sum's rate");
    assert_eq!(
        sumsnap_written(holder, RECORDED),
        [["sumsnap_bundle"]],
        "the stored entry keeps the sum key as written"
    );

    let entry = holder
        .rate_card_store()
        .unwrap()
        .entries()
        .into_iter()
        .next()
        .expect("the opening entry");
    let bytes = String::from_utf8(entry.value())
        .expect("an entry is JSON")
        .replace(RECORDED, LATER);
    let later = busbar_kernel::governance::persistence::prices::StoredEntry::from_value(
        entry.key,
        bytes.as_bytes(),
    )
    .expect("the entry reads back");
    let rebuilt = crate::root::rate_card_history::rate_card_of(&later.rate_card);
    assert_eq!(
        sumsnap_spend(&rebuilt, &format!("{LATER}\u{1f}m"), &usage),
        before,
        "a stored entry is priced by the members it recorded, never by the sum installed now"
    );
}

// AMENDSUM: an amendment of ONE member class on a lane whose entry prices that class through a
// sum corrects that class alone. The amended entry prices the amended class at the amended rate
// and every other member of the sum at the sum's rate, each under its own key; the sum key leaves
// that lane's entry (and its recorded members), so no class is priced twice and nothing is read
// from the installed sums later. The stored path, the store-less draft and the sealed card agree.

/// The amended window: `[0, AMENDSUM_UNTIL)`.
const AMENDSUM_UNTIL: u64 = 86_400_000;
/// An instant inside the amended window.
const AMENDSUM_INSIDE: u64 = 1;
/// An instant after it, priced by the opening entry.
const AMENDSUM_OUTSIDE: u64 = AMENDSUM_UNTIL + 1;
/// Ten of each member class.
const AMENDSUM_USAGE: [(&str, u64); 2] = [("widgets", 10), ("gadgets", 10)];

/// Declare `plane`'s sum `widget_points` of `[widgets, gadgets]`, and the card pricing it at 7 on
/// the plane's lane `m`, with that lane's rate card key.
fn amendsum_plane(plane: &str) -> (busbar_kernel::config::rate_card::RateCardFields, String) {
    busbar_kernel::governance::units::install_unit_sums(vec![sumsnap_sum(
        plane,
        "widget_points",
        &["widgets", "gadgets"],
    )])
    .expect("the plane's sum installs");
    (
        sumsnap_card(plane, "widget_points", 7),
        format!("{plane}\u{1f}m"),
    )
}

/// A store-less holder whose opening entry is `card` as the history prices it.
fn amendsum_memory_holder(
    card: &busbar_kernel::config::rate_card::RateCardFields,
) -> &'static RootHistory {
    let holder: &'static RootHistory = Box::leak(Box::default());
    let _ = holder.apply(
        crate::root::rate_card_history::rate_card_of(&card.with_sums_recorded()),
        0,
    );
    holder
}

/// Amend `[0, AMENDSUM_UNTIL)` of `lane` with `cells`, in that order; the digest of the card the
/// amendment sealed.
async fn amendsum_amend(holder: &RootHistory, lane: &str, cells: &[(&str, u64)]) -> [u8; 32] {
    let mut sealed = None;
    holder
        .amend(
            &super::Correction {
                effective_from: 0,
                effective_until: Some(AMENDSUM_UNTIL),
                appended_at: 20_000,
                author: busbar_kernel_ledger::cost::Author::Amend {
                    reason_hash: [9; 32],
                },
                cells: cells
                    .iter()
                    .map(|(class, nanos)| {
                        (
                            busbar_kernel_ledger::cost::LaneClass::new(lane, *class),
                            *nanos,
                        )
                    })
                    .collect(),
                fee: None,
                fee_plane: None,
            },
            |card, _| {
                sealed = Some(card.digest());
                Ok::<(), ()>(())
            },
        )
        .await
        .expect("the amendment lands");
    sealed.expect("the amendment sealed a card")
}

/// Each class of `expected` is priced at exactly its rate on `lane` at `at` (never unpriced).
fn amendsum_priced(holder: &RootHistory, lane: &str, at: u64, expected: &[(&str, u64)]) {
    let history = holder.history().expect("a history");
    let view = history.current();
    let (_, card) = view.rate_card_at(at).expect("a card covers the instant");
    for (class, nanos) in expected {
        assert_eq!(
            card.lane_pricing(lane).class_price(class),
            busbar_kernel_ledger::cost::ClassPrice::Nanos(*nanos),
            "{class} at {at}"
        );
    }
}

/// The stored amendment entry.
fn amendsum_entry(
    holder: &RootHistory,
) -> busbar_kernel::governance::persistence::prices::StoredEntry {
    holder
        .rate_card_store()
        .expect("the history is kept in the store")
        .entries()
        .into_iter()
        .find(|entry| {
            matches!(
                entry.author,
                busbar_kernel::governance::persistence::prices::EntryAuthor::Amend { .. }
            )
        })
        .expect("the amendment is stored")
}

/// The amended entry writes each member under its own key and neither writes nor records the sum
/// on the lane; the card the history prices for the window is the card the amendment sealed.
fn amendsum_written(holder: &RootHistory, plane: &str, lane: &str, sealed: [u8; 32]) {
    let entry = amendsum_entry(holder);
    let units: Vec<String> = entry.rate_card.plane_rate_cards[plane]["m"]
        .units
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        units,
        ["gadgets", "widgets"],
        "each member is its own key; the sum key is gone"
    );
    assert!(
        entry
            .rate_card
            .sums
            .as_ref()
            .and_then(|sums| sums.get(lane))
            .is_none_or(|members| !members.contains_key("widget_points")),
        "the amended entry records no members for a sum it no longer prices: {:?}",
        entry.rate_card.sums
    );
    let history = holder.history().expect("a history");
    assert_eq!(
        history
            .current()
            .entry_at(AMENDSUM_INSIDE)
            .expect("the amended entry")
            .rate_card()
            .digest(),
        sealed,
        "the history prices the card the amendment sealed"
    );
}

/// Base: the stored amended entry kept `widget_points` beside the new `widgets` key, so `widgets`
/// had two rates and `ClassRates::from_pairs` made it unpriced: the window billed 70 (gadgets
/// only) instead of 180, and the card the history priced was not the card the amendment sealed.
/// The store-less draft already priced 180 (its card is in classes); it must keep doing so.
#[tokio::test]
async fn an_amendment_of_one_member_of_a_priced_sum_reprices_that_member_alone() {
    const PLANE: &str = "amendsum_member";
    let (card, lane) = amendsum_plane(PLANE);
    let core = crate::root::real_store::core().await;
    let holder = price_holder(core, &card).await;
    assert_eq!(
        sumsnap_spend_at(holder, &lane, AMENDSUM_INSIDE, &AMENDSUM_USAGE),
        140,
        "the sum prices both members at its rate"
    );
    let sealed = amendsum_amend(holder, &lane, &[("widgets", 11)]).await;
    let memory = amendsum_memory_holder(&card);
    amendsum_amend(memory, &lane, &[("widgets", 11)]).await;
    for holder in [holder, memory] {
        amendsum_priced(
            holder,
            &lane,
            AMENDSUM_INSIDE,
            &[("widgets", 11), ("gadgets", 7)],
        );
        amendsum_priced(
            holder,
            &lane,
            AMENDSUM_OUTSIDE,
            &[("widgets", 7), ("gadgets", 7)],
        );
        assert_eq!(
            sumsnap_spend_at(holder, &lane, AMENDSUM_INSIDE, &AMENDSUM_USAGE),
            10 * 11 + 10 * 7,
            "inside the window: the amended member at its new rate, the other at the sum's"
        );
        assert_eq!(
            sumsnap_spend_at(holder, &lane, AMENDSUM_OUTSIDE, &AMENDSUM_USAGE),
            20 * 7,
            "outside the window the sum is untouched"
        );
    }
    amendsum_written(holder, PLANE, &lane, sealed);
}

/// Base: after a restart on the same store, and from the stored entry's bytes read back, the
/// amended window billed 70 instead of 180 (`widgets` unpriced: the stored entry priced it twice).
#[tokio::test]
async fn an_amendment_of_one_member_of_a_priced_sum_survives_a_restart_and_a_reread() {
    const PLANE: &str = "amendsum_restart";
    let (card, lane) = amendsum_plane(PLANE);
    let core = crate::root::real_store::core().await;
    let holder = price_holder(core.clone(), &card).await;
    let sealed = amendsum_amend(holder, &lane, &[("widgets", 11)]).await;
    let restarted = price_holder(core, &card).await;
    amendsum_priced(
        restarted,
        &lane,
        AMENDSUM_INSIDE,
        &[("widgets", 11), ("gadgets", 7)],
    );
    amendsum_priced(
        restarted,
        &lane,
        AMENDSUM_OUTSIDE,
        &[("widgets", 7), ("gadgets", 7)],
    );
    assert_eq!(
        sumsnap_spend_at(restarted, &lane, AMENDSUM_INSIDE, &AMENDSUM_USAGE),
        10 * 11 + 10 * 7
    );
    assert_eq!(
        sumsnap_spend_at(restarted, &lane, AMENDSUM_OUTSIDE, &AMENDSUM_USAGE),
        20 * 7
    );
    amendsum_written(restarted, PLANE, &lane, sealed);

    let entry = amendsum_entry(restarted);
    let reread = busbar_kernel::governance::persistence::prices::StoredEntry::from_value(
        entry.key,
        &entry.value(),
    )
    .expect("the amended entry reads back");
    let rebuilt = crate::root::rate_card_history::rate_card_of(&reread.rate_card);
    assert_eq!(
        sumsnap_spend(&rebuilt, &lane, &AMENDSUM_USAGE),
        10 * 11 + 10 * 7,
        "the stored bytes price the amendment the same on every node"
    );
    assert_eq!(rebuilt.digest(), sealed);
}

/// One correction naming the sum AND one of its members, in either order: deterministic and
/// never double-priced. The sum's cell sets the sum's rate first; the member's explicit rate then
/// wins for that member and the sum's (new) rate applies to every other member, each under its own
/// key. Base: the stored entry priced `widgets` twice (unpriced), billing 130 instead of 240; the
/// store-less draft set a cell for the sum's name (a class nothing ledgers) and left `gadgets` at
/// the old 7, billing 180 instead of 240.
#[tokio::test]
async fn an_amendment_naming_a_sum_and_one_member_prices_the_member_explicitly_and_the_rest_at_the_sum(
) {
    const PLANE: &str = "amendsum_both";
    let (card, lane) = amendsum_plane(PLANE);
    let orders: [[(&str, u64); 2]; 2] = [
        [("widget_points", 13), ("widgets", 11)],
        [("widgets", 11), ("widget_points", 13)],
    ];
    for cells in orders {
        let core = crate::root::real_store::core().await;
        let holder = price_holder(core, &card).await;
        let sealed = amendsum_amend(holder, &lane, &cells).await;
        let memory = amendsum_memory_holder(&card);
        amendsum_amend(memory, &lane, &cells).await;
        for holder in [holder, memory] {
            amendsum_priced(
                holder,
                &lane,
                AMENDSUM_INSIDE,
                &[("widgets", 11), ("gadgets", 13)],
            );
            amendsum_priced(
                holder,
                &lane,
                AMENDSUM_OUTSIDE,
                &[("widgets", 7), ("gadgets", 7)],
            );
            assert_eq!(
                sumsnap_spend_at(holder, &lane, AMENDSUM_INSIDE, &AMENDSUM_USAGE),
                10 * 11 + 10 * 13,
                "{cells:?}: the member at its explicit rate, the rest at the sum's new rate"
            );
            assert_eq!(
                sumsnap_spend_at(holder, &lane, AMENDSUM_OUTSIDE, &AMENDSUM_USAGE),
                20 * 7
            );
        }
        amendsum_written(holder, PLANE, &lane, sealed);
    }
}

/// Declare `plane`'s sum `widget_points` of `[widgets, gadgets]` alone.
fn amendsum_declare(plane: &str) {
    busbar_kernel::governance::units::install_unit_sums(vec![sumsnap_sum(
        plane,
        "widget_points",
        &["widgets", "gadgets"],
    )])
    .expect("the plane's sum installs");
}

/// A card pricing, on `plane`, each `(lane, units)` as written.
fn amendsum_lanes(
    plane: &str,
    lanes: &[(&str, Vec<(&str, u64)>)],
) -> busbar_kernel::config::rate_card::RateCardFields {
    busbar_kernel::config::rate_card::RateCardFields {
        plane_rate_cards: std::collections::BTreeMap::from([(
            plane.to_string(),
            lanes
                .iter()
                .map(|(lane, units)| {
                    (
                        lane.to_string(),
                        busbar_kernel::config::RateEntryCfg::of(units.iter().copied()),
                    )
                })
                .collect(),
        )]),
        ..busbar_kernel::config::rate_card::RateCardFields::default()
    }
}

/// An amendment naming a sum its plane declares that the base entry does NOT price prices the
/// sum: the entry writes the sum key and records the members the installed sums give it now,
/// exactly as a configured card pricing the sum is recorded (none of its members is priced, so no
/// class is priced twice). Tried over a card that records another lane's sum and over a card that
/// records none. Base: over the recording card the cell landed as a plain class no usage is
/// ledgered under, so widgets and gadgets stayed unpriced in the window (30 instead of 290); over
/// the card recording none the history priced the sum but the sealed card priced that plain class,
/// so the card sealed was not the card the history priced.
#[tokio::test]
async fn an_amendment_naming_a_declared_sum_the_entry_does_not_price_prices_the_sum() {
    const PLANE: &str = "amendsum_unpriced";
    amendsum_declare(PLANE);
    let m = format!("{PLANE}\u{1f}m");
    let usage = [("widgets", 10), ("gadgets", 10), ("sprockets", 10)];
    let cards = [
        amendsum_lanes(PLANE, &[("m", vec![("sprockets", 3)])]),
        amendsum_lanes(
            PLANE,
            &[
                ("m", vec![("sprockets", 3)]),
                ("n", vec![("widget_points", 7)]),
            ],
        ),
    ];
    for card in cards {
        let core = crate::root::real_store::core().await;
        let holder = price_holder(core, &card).await;
        let sealed = amendsum_amend(holder, &m, &[("widget_points", 13)]).await;
        let memory = amendsum_memory_holder(&card);
        amendsum_amend(memory, &m, &[("widget_points", 13)]).await;
        for holder in [holder, memory] {
            amendsum_priced(
                holder,
                &m,
                AMENDSUM_INSIDE,
                &[("widgets", 13), ("gadgets", 13), ("sprockets", 3)],
            );
            amendsum_priced(holder, &m, AMENDSUM_OUTSIDE, &[("sprockets", 3)]);
            assert_eq!(
                sumsnap_spend_at(holder, &m, AMENDSUM_INSIDE, &usage),
                10 * 13 + 10 * 13 + 10 * 3,
                "the sum prices its members in the window"
            );
        }
        let entry = amendsum_entry(holder);
        let units: Vec<String> = entry.rate_card.plane_rate_cards[PLANE]["m"]
            .units
            .keys()
            .cloned()
            .collect();
        assert_eq!(
            units,
            ["sprockets", "widget_points"],
            "the sum key, as written"
        );
        assert_eq!(
            entry
                .rate_card
                .sums
                .as_ref()
                .and_then(|sums| sums.get(&m))
                .and_then(|members| members.get("widget_points"))
                .cloned(),
            Some(vec!["widgets".to_string(), "gadgets".to_string()]),
            "the entry records the members it prices the sum by: {:?}",
            entry.rate_card.sums
        );
        assert_eq!(
            holder
                .history()
                .expect("a history")
                .current()
                .entry_at(AMENDSUM_INSIDE)
                .expect("the amended entry")
                .rate_card()
                .digest(),
            sealed,
            "the history prices the card the amendment sealed"
        );
    }
}

/// An amendment naming a sum the base entry does not price, over an entry that prices one of its
/// members explicitly. Pricing the sum key beside that member would price the member twice, the
/// card configuration validation refuses ("price a sum or its member classes, never both"), so
/// the sum is written through its members. The amendment is the newer statement about the sum, so
/// every member takes the sum's rate, the explicitly priced one included (as any amended cell
/// replaces the rate the base entry held); only a member the SAME correction also names keeps its
/// own rate, the both-named rule. Base: the sum landed as a plain class; gadgets stayed unpriced
/// and widgets kept 5 (50 instead of 260; 50 instead of 240 with widgets named).
#[tokio::test]
async fn an_amendment_of_an_unpriced_sum_over_an_explicit_member_prices_every_member_once() {
    const PLANE: &str = "amendsum_member_kept";
    amendsum_declare(PLANE);
    let m = format!("{PLANE}\u{1f}m");
    let card = amendsum_lanes(PLANE, &[("m", vec![("widgets", 5)])]);
    let cases: [(Vec<(&str, u64)>, [(&str, u64); 2]); 3] = [
        (
            vec![("widget_points", 13)],
            [("widgets", 13), ("gadgets", 13)],
        ),
        (
            vec![("widget_points", 13), ("widgets", 11)],
            [("widgets", 11), ("gadgets", 13)],
        ),
        (
            vec![("widgets", 11), ("widget_points", 13)],
            [("widgets", 11), ("gadgets", 13)],
        ),
    ];
    for (cells, expected) in cases {
        let core = crate::root::real_store::core().await;
        let holder = price_holder(core, &card).await;
        let sealed = amendsum_amend(holder, &m, &cells).await;
        let memory = amendsum_memory_holder(&card);
        amendsum_amend(memory, &m, &cells).await;
        for holder in [holder, memory] {
            amendsum_priced(holder, &m, AMENDSUM_INSIDE, &expected);
            amendsum_priced(holder, &m, AMENDSUM_OUTSIDE, &[("widgets", 5)]);
            assert_eq!(
                sumsnap_spend_at(holder, &m, AMENDSUM_INSIDE, &AMENDSUM_USAGE),
                10 * expected[0].1 + 10 * expected[1].1,
                "{cells:?}"
            );
        }
        amendsum_written(holder, PLANE, &m, sealed);
    }
}
