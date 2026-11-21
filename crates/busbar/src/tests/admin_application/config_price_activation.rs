// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use axum::http::StatusCode;
use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::persistence::{
    Address, AttemptId, BackendInfo, Call, ClockObservation, DatasetId, Decision, Failure,
    Mutation, Page, PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_kernel::config::overlay::OverlayStore;
use busbar_kernel::config::overlay::{persist_root_async, RootSettings};
use busbar_kernel::persistence::facade::CoreStore;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
const BASE_FEE: i64 = 0;
const CANDIDATE_BODY_CAP: usize = 5_000_123;
/// The LLM plane's instance name: what its card and fees are keyed by.
const LLM: &str = "llm";
use crate::root::test_plugins as plugins;
/// The fixture's data listener serves plaintext deliberately. The operator file states that
/// acceptance, so a document edit rebuilt from it is judged as the serving generation was
/// (BUSBAR-3172 refuses the candidate otherwise).
fn served_plaintext() -> json::Value {
    json::json!({ "accept": ["plaintext"], "reason": "test fixture data listener" })
}
/// A price and a non-price change in one settings PUT. ROOT-TERM-CUT: the per-request fee is the
/// LLM plane's own (`pools.fees.per_request`), so it changes only through a document edit of the
/// plane block; root settings carry no fee.
fn price_edit(fee: i64) -> json::Value {
    json::json!({"document_patch": {"set": {
        "/pools/fees/per_request": fee,
        "/limits/request_body_max_bytes": CANDIDATE_BODY_CAP,
    }}})
}
/// Diagnostic: the operator log lines a handler on this thread writes while `body` runs.
#[derive(Clone)]
struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for LogCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
async fn put(addr: std::net::SocketAddr, fee: i64) -> reqwest::Response {
    crate::root::test_plugins::operator_client()
        .put(format!("http://{addr}/api/v1/admin/config/settings"))
        .json(&price_edit(fee))
        .send()
        .await
        .unwrap()
}
/// The per-request fee a card charges for the LLM plane; a card that states no plane fees charges
/// none.
fn llm_fee(card: &busbar_kernel::config::card::CardFields) -> i64 {
    card.plane_fees.get(LLM).map_or(0, |fees| fees.per_request)
}
async fn reload(addr: std::net::SocketAddr) -> reqwest::Response {
    crate::root::test_plugins::operator_client()
        .post(format!("http://{addr}/api/v1/admin/config/reload"))
        .send()
        .await
        .unwrap()
}
/// The LLM plane's per-request fee the stored document edit writes over the operator file at
/// `base`: the durable desired fee, read the way a boot composes it.
async fn stored_fee(backend: &OverlayStore, base: &std::path::Path) -> Option<i64> {
    let patch = backend
        .read_required_async()
        .await
        .unwrap()
        .and_then(|doc| doc.document_patch)?;
    let text = patch
        .patched_text(&std::fs::read_to_string(base).unwrap(), |_| Ok(()))
        .expect("the stored document edit composes onto the operator file");
    let deploy =
        busbar_kernel::config::deploy_from_yaml_str(&text, &crate::root::boot::axis_test_grammar())
            .expect("the composed document parses as boot reads it");
    deploy.plane_fees.get(LLM).map(|fees| fees.per_request)
}
#[tokio::test]
async fn an_absent_card_and_unchanged_prices_allow_a_successful_settings_handler() {
    const CHILD: &str = "BUSBAR_ADMIN_PRICE_ACTIVATION_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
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
    let directory = plugins::scratch("admin-store-overlay");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": served_plaintext(),
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["plugins"] = plugins::config_document(&plugins::trusted_config(&directory));
    // The test binds the rate-card history itself (its own Store calls), so the served boot
    // binds no book; its limits are confirmed once that history is bound.
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .without_book(),
    )
    .await;
    let dir = directory.clone();
    let config_path = dir.join("config.yaml");
    let providers_path = dir.join("providers.yaml");
    std::fs::write(
        &config_path,
        busbar_contract::yaml::to_string(&document).unwrap(),
    )
    .unwrap();
    std::fs::write(&providers_path, "{}\n").unwrap();
    app.config_path = Some(config_path.clone());
    app.providers_path = Some(providers_path);
    // A document edit binds to the operator sources the installed generation was read from.
    app.document_source_fingerprints = Some(
        busbar_kernel::config::document_patch::SourceFingerprints::from_sources(
            &busbar_contract::yaml::to_string(&document).unwrap(),
            "{}\n",
        ),
    );
    let calls = app
        .governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .expect("actual Store calls");
    crate::root::kernel::ROOT_CARD
        .keep_in_store(calls.clone(), 103)
        .expect("actual rate history binds once");
    crate::root::kernel::ROOT_CARD
        .boot_in_store(None)
        .await
        .expect("actual rate history boots");
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(calls)
        .expect("actual Store overlay");
    app.overlay_path = Some(overlay.clone());
    let served = prepared.serve(app).await;
    let handle = Arc::clone(served.handle());
    let (addr, server, _served) = served.into_parts();
    let before = handle.load();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = LogCapture(Arc::clone(&log));
    let _capture = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let first = put(addr, BASE_FEE).await;
    let first_status = first.status();
    assert_eq!(
        first_status,
        StatusCode::OK,
        "{:?} <- operator log of the refused settings PUT",
        String::from_utf8_lossy(&log.lock().unwrap())
    );
    assert!(!Arc::ptr_eq(&handle.load(), &before));
    assert_eq!(stored_fee(&overlay, &config_path).await, Some(BASE_FEE));
    assert_eq!(
        busbar_kernel::config::limits::installed().map(|limits| limits.request_body_max_bytes),
        Some(CANDIDATE_BODY_CAP)
    );
    let next = handle.load();
    assert_eq!(reload(addr).await.status(), StatusCode::OK);
    assert!(!Arc::ptr_eq(&handle.load(), &next));
    server.abort();
    println!("{WITNESS}");
}

/// E:87 (MONEY). A root `rate_card` `cache_write_utok: 0` that arrives after startup (an edited
/// config.yaml reloaded, or an environment value interpolated at boot) is the 1.5.5 spelling of "no
/// separate write tariff": it is refused, audited and named with its remedy, and the running card is
/// unchanged; it never makes cache writes free.
#[tokio::test]
async fn reload_refuses_a_root_yaml_zero_cache_write() {
    const CHILD: &str = "BUSBAR_ZERO_CACHE_WRITE_RELOAD_CHILD";
    const WITNESS: &str = "actual root zero cache write refusals completed";
    const REFUSAL: &str = "rate_card.test-model.cache_write_utok: 0 is refused";
    const REMEDY: &str = "Remove the key (writes price at input_utok)";
    const ZERO_WRITE_VAR: &str = "BUSBAR_T_ZERO_WRITE";
    isolated!(CHILD, WITNESS, witness = "zero cache write");
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("admin-zero-cache-write");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": served_plaintext(),
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["plugins"] = plugins::config_document(&plugins::trusted_config(&directory));
    // The test binds the rate-card history itself (its own Store calls), so the served boot
    // binds no book; its limits are confirmed once that history is bound.
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .without_book(),
    )
    .await;
    let config_path = directory.join("config.yaml");
    let providers_path = directory.join("providers.yaml");
    std::fs::write(
        &config_path,
        busbar_contract::yaml::to_string(&document).unwrap(),
    )
    .unwrap();
    std::fs::write(&providers_path, "{}\n").unwrap();
    app.config_path = Some(config_path.clone());
    app.providers_path = Some(providers_path.clone());
    let calls = app
        .governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .expect("actual Store calls");
    crate::root::kernel::ROOT_CARD
        .keep_in_store(calls.clone(), 103)
        .expect("actual rate history binds once");
    crate::root::kernel::ROOT_CARD
        .boot_in_store(None)
        .await
        .expect("actual rate history boots");
    app.overlay_path = Some(
        busbar_kernel::config::overlay::OverlayStore::from_core(calls)
            .expect("actual Store overlay"),
    );
    // The running card: writes priced at input_utok (no separate write tariff).
    let running = std::collections::BTreeMap::from([(
        "test-model".to_string(),
        busbar_kernel::config::RateEntryCfg {
            input_utok: 2.5,
            output_utok: 10.0,
            ..Default::default()
        },
    )]);
    app.cost = Arc::new(busbar_kernel::cost::CostModel::resolve_parts(
        Some(&running),
        0,
        &Default::default(),
    ));
    let served = prepared.serve(app).await;
    let handle = Arc::clone(served.handle());
    let (addr, server, _served) = served.into_parts();
    let before = handle.load();
    assert_eq!(
        before.cost.routing_price("test-model", "cache_write"),
        Some(2.5),
        "the running card prices a write at input_utok"
    );

    // A root `rate_card:` is the 1.5.5 shape this refusal exists for (a plane block's card is not a
    // 1.5.5 shape): a runtime edit that pastes one back is refused by name, never made free.
    let mut edited = document.clone();
    edited["rate_card"] = json::json!({
        "test-model": {"input_utok": 2.5, "output_utok": 10, "cache_write_utok": 0}
    });
    std::fs::write(
        &config_path,
        busbar_contract::yaml::to_string(&edited).unwrap(),
    )
    .unwrap();
    let rejected_before = rejected_reloads();
    let refused = reload(addr).await;
    let status = refused.status();
    let body = refused.text().await.unwrap();
    assert!(
        status.is_client_error() && body.contains(REFUSAL) && body.contains(REMEDY),
        "the reload refuses with the key and the remedy: {status} {body}"
    );
    assert_eq!(
        rejected_reloads(),
        rejected_before + 1,
        "the refused reload is audited as rejected, once"
    );
    let after = handle.load();
    assert!(Arc::ptr_eq(&after, &before), "the running App is unchanged");
    assert_eq!(after.config_version, before.config_version);
    assert_eq!(
        after.cost.routing_price("test-model", "cache_write"),
        Some(2.5),
        "the running card still prices a write at input_utok, never 0"
    );
    server.abort();

    // At boot, a root write rate that interpolates to 0 from the environment is refused by the same
    // reader, before anything is built (this child process is this test's alone).
    std::env::set_var(ZERO_WRITE_VAR, "0");
    std::fs::write(
        &config_path,
        format!(
            "{}\nrate_card:\n  test-model:\n    input_utok: 2.5\n    output_utok: 10\n    \
             cache_write_utok: ${{{ZERO_WRITE_VAR}}}\n",
            busbar_contract::yaml::to_string(&document).unwrap()
        ),
    )
    .unwrap();
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let refused = match busbar_kernel::appbuild::read_config_documents(
        &config_path,
        Some(&providers_path),
        false,
        busbar_kernel::config::EnvSubst::Strict,
        &*rules,
        busbar_kernel::appbuild::DocumentPatchLoad {
            patch: None,
            providers_patch: None,
            admission: None,
        },
    ) {
        Ok(_) => panic!("a root write rate interpolated to 0 refuses boot"),
        Err(refused) => refused,
    };
    assert!(
        refused.contains(REFUSAL) && refused.contains(REMEDY),
        "the boot refusal names the key and the remedy: {refused}"
    );
    println!("{WITNESS}");
}

/// How many `config.reload` rows the audit holds as rejected.
/// One line naming why an actual-root child failed: its served node's warnings and errors, then
/// its panic (location and message), escape sequences removed.
fn child_cause(errors: &str) -> String {
    let plain: String = errors
        .split('\u{1b}')
        .enumerate()
        .map(|(at, piece)| match at {
            0 => piece,
            _ => piece.split_once('m').map_or(piece, |(_, rest)| rest),
        })
        .collect();
    let mut cause: Vec<&str> = plain
        .lines()
        .filter(|line| line.contains(" WARN ") || line.contains(" ERROR "))
        .take(4)
        .collect();
    if let Some((_, panic)) = plain.split_once("panicked at ") {
        cause.extend(panic.lines().take(2));
    }
    cause.join(" | ")
}

fn rejected_reloads() -> usize {
    busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(
            0,
            busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES,
            Some("config.reload"),
            None,
        )
        .iter()
        .filter(|row| {
            row.resource == "config:disk"
                && row.outcome == busbar_kernel::audit_ring::OUTCOME_REJECTED
        })
        .count()
}

const REFUSED_CANDIDATE_FEE: i64 = 71_001;
const UNKNOWN_CANDIDATE_FEE: i64 = 71_002;
const REFUSED_ACTIVATION_FEE: i64 = 71_003;
const UNKNOWN_ACTIVATION_FEE: i64 = 71_004;
const PENDING_ACTIVATION_FEE: i64 = 71_005;
const PRE_PUBLICATION_PANIC_FEE: i64 = 71_006;
const POST_PUBLICATION_PANIC_FEE: i64 = 71_007;
const REFUSED_CONFIG_FEE: i64 = 71_008;
const UNKNOWN_CONFIG_FEE: i64 = 71_009;
const NONPRICE_BODY_CAP: usize = CANDIDATE_BODY_CAP + 1;
const COMPLETION_TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn settings_refuses_unconfirmed_prices_then_reload_confirms_the_exact_candidate_once() {
    const WITNESS: &str = "actual rate activation assertions completed";
    const CASE: &str = "BUSBAR_ADMIN_PRICE_CASE";
    if std::env::var_os(CASE).is_none() {
        for case in &["0", "1", "2", "3"] {
            struct Child(std::process::Child);
            impl Drop for Child {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            let name = std::thread::current()
                .name()
                .expect("exact test name")
                .to_string();
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CASE, case)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("start exact actual-root scenario"),
            );
            // The child's panic and the served node's warnings are on its stderr: drained while
            // it runs (a full pipe would stall it) and named on the failure's first line.
            let mut errors = child.0.stderr.take().unwrap();
            let errors = std::thread::spawn(move || {
                use std::io::Read;
                let mut text = String::new();
                errors.read_to_string(&mut text).map(|_| text)
            });
            let until = Instant::now() + Duration::from_secs(60);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    use std::io::Read;
                    let mut output = String::new();
                    child
                        .0
                        .stdout
                        .take()
                        .unwrap()
                        .read_to_string(&mut output)
                        .unwrap();
                    let errors = errors.join().unwrap().unwrap();
                    assert!(
                        status.success(),
                        "actual-root scenario {case} failed: {status}: {}\n--- stderr:\n{errors}\n--- stdout:\n{output}",
                        child_cause(&errors)
                    );
                    assert!(
                        output.contains(WITNESS),
                        "scenario {case} did not complete: {output}"
                    );
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "actual-root price scenario {case} timed out"
                );
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
        return;
    }
    let selected_case = std::env::var(CASE).unwrap();
    assert!(
        ["0", "1", "2", "3"].contains(&selected_case.as_str()),
        "unknown exact price case"
    );

    for (case, (fee, activation, unknown)) in [
        (REFUSED_CANDIDATE_FEE, false, false),
        (UNKNOWN_CANDIDATE_FEE, false, true),
        (REFUSED_ACTIVATION_FEE, true, false),
        (UNKNOWN_ACTIVATION_FEE, true, true),
    ]
    .into_iter()
    .enumerate()
    {
        if case.to_string() != selected_case {
            continue;
        }
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch("admin-store-overlay");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = crate::root::test_plugins::application_store_settings(&directory);
        assert!(
            settings.is_object(),
            "the actual store settings are an object"
        );
        let operator = crate::distribution::rig::native_admin::bind_operator(
            &crate::root::test_plugins::trusted_config(&directory),
        );
        let mut document = json::json!({
            "providers": {},
            "listen_insecure_transport": served_plaintext(),
            "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
            "auth": { "chain": [], "admin_auth": [operator] },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        });
        document["plugins"] = plugins::config_document(&plugins::trusted_config(&directory));
        // The test binds the rate-card history itself (its own Store calls), so the served boot
        // binds no book; its limits are confirmed once that history is bound.
        let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
            crate::distribution::rig::native_admin::AdminServing::new(
                document.clone(),
                crate::root::test_plugins::trusted_config(&directory),
            )
            .without_overlay()
            .without_book(),
        )
        .await;
        let dir = directory.clone();
        let config_path = dir.join("config.yaml");
        let providers_path = dir.join("providers.yaml");
        std::fs::write(
            &config_path,
            busbar_contract::yaml::to_string(&document).unwrap(),
        )
        .unwrap();
        std::fs::write(&providers_path, "{}\n").unwrap();
        app.config_path = Some(config_path.clone());
        app.providers_path = Some(providers_path);
        // A document edit binds to the operator sources the installed generation was read from.
        app.document_source_fingerprints = Some(
            busbar_kernel::config::document_patch::SourceFingerprints::from_sources(
                &busbar_contract::yaml::to_string(&document).unwrap(),
                "{}\n",
            ),
        );

        let price_faults = PriceStoreFaults::new(false).await;
        crate::root::kernel::ROOT_CARD
            .keep_in_store(price_faults.core(), 103)
            .expect("actual rate history binds once");
        crate::root::kernel::ROOT_CARD
            .boot_in_store(None)
            .await
            .expect("actual rate history boots");
        let book = crate::root::kernel::ROOT_CARD
            .card_store()
            .expect("actual loaded card history")
            .clone();
        let _opening = book
            .entries()
            .into_iter()
            .find(|entry| llm_fee(&entry.card) == BASE_FEE)
            .expect("actual opening card");
        let candidate_tag = b'E';
        let activation_tag = b'S';
        price_faults.writes.lock().unwrap().clear();
        let overlay_faults = PriceStoreFaults::new(true).await;
        let overlay =
            busbar_kernel::config::overlay::OverlayStore::from_core(overlay_faults.core())
                .expect("actual Store overlay");
        app.overlay_path = Some(overlay.clone());
        let served = prepared.serve(app).await;
        let handle = Arc::clone(served.handle());
        let (addr, server, _served) = served.into_parts();

        let before = handle.load();
        let before_limits = busbar_kernel::config::limits::installed();
        let before_price = live_price(&book);
        let target_tag = if activation {
            activation_tag
        } else {
            candidate_tag
        };
        price_faults.tag.store(target_tag, Ordering::SeqCst);
        price_faults
            .mode
            .store(if unknown { 2 } else { 1 }, Ordering::SeqCst);

        let refused = put(addr, fee).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        // The refusal's own words: they tell a refusal before config persistence from one after.
        let refusal = refused.text().await.unwrap_or_default();
        assert!(Arc::ptr_eq(&handle.load(), &before));
        assert_eq!(handle.load().config_version, before.config_version);
        assert_eq!(live_price(&book), before_price);
        assert_eq!(
            busbar_kernel::config::limits::installed().map(|limits| limits.request_body_max_bytes),
            before_limits
                .as_ref()
                .map(|limits| limits.request_body_max_bytes)
        );
        let stored = stored_fee(&overlay, &config_path).await;
        // The refusal's reason leads: a failure summary keeps only a line's first characters.
        let reason = refusal.split("\"message\":\"").nth(1).unwrap_or(&refusal);
        assert_eq!(
            stored,
            Some(fee),
            "s={stored:?} {reason} | case {case}, wanted {fee}: config and prices can use different Stores"
        );
        let submitted = price_faults.attempts(target_tag);
        assert!(
            !submitted.is_empty(),
            "an actual rate-card record was submitted"
        );
        let candidate = book
            .pending()
            .expect("the unconfirmed exact candidate retains custody");
        assert!(
            submitted.iter().all(|attempt| attempt == &submitted[0]),
            "retries retain the immutable actual key/body"
        );

        assert!(persist_root_async(Some(&overlay), &RootSettings::default())
            .await
            .is_err());
        assert_eq!(put(addr, fee).await.status(), StatusCode::BAD_REQUEST);
        let applied = crate::root::test_plugins::operator_client()
            .post(format!("http://{addr}/api/v1/admin/config/apply"))
            .json(&json::json!({"config": document}))
            .send()
            .await
            .unwrap();
        assert_eq!(applied.status(), StatusCode::BAD_REQUEST);
        assert!(Arc::ptr_eq(&handle.load(), &before));
        assert_eq!(
            book.pending(),
            Some(candidate),
            "quarantine creates no new candidate"
        );

        let original = std::fs::read(&config_path).unwrap();
        let mut invalid = document.clone();
        invalid["groups"] = json::json!({"broken": {"parent": "missing"}});
        std::fs::write(
            &config_path,
            busbar_contract::yaml::to_string(&invalid).unwrap(),
        )
        .unwrap();
        assert_eq!(reload(addr).await.status(), StatusCode::BAD_REQUEST);
        assert!(Arc::ptr_eq(&handle.load(), &before));
        assert_eq!(live_price(&book), before_price);
        assert_eq!(put(addr, fee).await.status(), StatusCode::BAD_REQUEST);
        std::fs::write(&config_path, original).unwrap();

        price_faults.mode.store(0, Ordering::SeqCst);
        assert_eq!(reload(addr).await.status(), StatusCode::OK);
        assert!(
            book.pending().is_none(),
            "actual reload confirms and publishes the retained candidate"
        );
        assert!(!Arc::ptr_eq(&handle.load(), &before));
        assert_eq!(
            live_price(&book),
            LivePrice {
                fee,
                epoch: before_price.epoch + 1
            }
        );
        assert_eq!(
            busbar_kernel::config::limits::installed().map(|limits| limits.request_body_max_bytes),
            Some(CANDIDATE_BODY_CAP)
        );
        let confirmed = price_faults.attempts(target_tag);
        assert_eq!(confirmed[0], submitted[0]);
        assert!(confirmed.iter().all(|attempt| attempt.0 == submitted[0].0));
        if activation {
            let mut phases: Vec<_> = confirmed
                .iter()
                .map(|(_, bytes)| status_phase(bytes))
                .collect();
            phases.dedup();
            assert_eq!(
                phases,
                ["activating", "active"],
                "authorization is durable before final Active publication"
            );
            let submissions = price_faults.native_attempts.lock().unwrap().clone();
            let mut native_phases: Vec<_> = submissions
                .iter()
                .map(|(phase, _, _)| phase.clone())
                .collect();
            native_phases.dedup();
            assert_eq!(native_phases, phases);
            for phase in ["activating", "active"] {
                let bodies: Vec<_> = confirmed
                    .iter()
                    .filter(|(_, bytes)| status_phase(bytes) == phase)
                    .collect();
                assert!(!bodies.is_empty());
                assert!(
                    bodies.iter().all(|body| *body == bodies[0]),
                    "retries of {phase} retain their exact key/body"
                );
                let native: Vec<_> = submissions
                    .iter()
                    .filter(|(actual, _, _)| actual == phase)
                    .collect();
                assert!(!native.is_empty());
                assert!(
                    native.iter().all(|attempt| *attempt == native[0]),
                    "retries of {phase} retain their native AttemptId and candidate fingerprint"
                );
            }
            assert_ne!(
                submissions.first().unwrap().1,
                submissions.last().unwrap().1,
                "distinct protocol transitions have distinct immutable native attempts"
            );
        } else {
            assert!(
                confirmed.iter().all(|attempt| attempt == &submitted[0]),
                "every preparation retry uses the same actual key/body"
            );
        }
        let durable = confirmed.last().expect("the exact candidate was confirmed");
        assert_eq!(
            price_faults.read_value(&durable.0).await,
            Some(durable.1.clone())
        );
        let entries = book.entries();
        let confirmed_entry = entries
            .iter()
            .find(|entry| llm_fee(&entry.card) == fee)
            .expect("actual candidate published");
        assert_eq!(
            confirmed_entry.key, candidate,
            "reload publishes the retained immutable candidate exactly once"
        );
        assert_eq!(
            entries
                .iter()
                .filter(|entry| llm_fee(&entry.card) == fee)
                .count(),
            1
        );
        assert_eq!(
            confirmed_entry.actor,
            format!(
                "config/settings document patch by {}",
                busbar_kernel::auth::AuthPrincipal(None).actor_id()
            )
        );
        assert!(persist_root_async(Some(&overlay), &RootSettings::default())
            .await
            .is_err());

        price_faults
            .refuse_all_card_writes
            .store(true, Ordering::SeqCst);
        assert_eq!(reload(addr).await.status(), StatusCode::OK);
        let nonprice = crate::root::test_plugins::operator_client()
            .put(format!("http://{addr}/api/v1/admin/config/settings"))
            .json(&json::json!({"limits": {"request_body_max_bytes": NONPRICE_BODY_CAP}}))
            .send()
            .await
            .unwrap();
        assert_eq!(nonprice.status(), StatusCode::OK);
        assert_eq!(
            busbar_kernel::config::limits::installed().map(|limits| limits.request_body_max_bytes),
            Some(NONPRICE_BODY_CAP)
        );
        assert_eq!(live_price(&book).epoch, before_price.epoch + 1);
        assert_eq!(price_faults.attempts(target_tag).len(), confirmed.len());
        server.abort();
    }
    println!("{WITNESS}");
}
#[tokio::test]
async fn config_refusal_or_unknown_reply_never_attempts_price_activation() {
    const WITNESS: &str = "actual rate activation assertions completed";
    const CASE: &str = "BUSBAR_ADMIN_PRICE_CASE";
    if std::env::var_os(CASE).is_none() {
        for case in &["false", "true"] {
            struct Child(std::process::Child);
            impl Drop for Child {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            let name = std::thread::current()
                .name()
                .expect("exact test name")
                .to_string();
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CASE, case)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("start exact actual-root scenario"),
            );
            // The child's panic and the served node's warnings are on its stderr: drained while
            // it runs (a full pipe would stall it) and named on the failure's first line.
            let mut errors = child.0.stderr.take().unwrap();
            let errors = std::thread::spawn(move || {
                use std::io::Read;
                let mut text = String::new();
                errors.read_to_string(&mut text).map(|_| text)
            });
            let until = Instant::now() + Duration::from_secs(60);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    use std::io::Read;
                    let mut output = String::new();
                    child
                        .0
                        .stdout
                        .take()
                        .unwrap()
                        .read_to_string(&mut output)
                        .unwrap();
                    let errors = errors.join().unwrap().unwrap();
                    assert!(
                        status.success(),
                        "actual-root scenario {case} failed: {status}: {}\n--- stderr:\n{errors}\n--- stdout:\n{output}",
                        child_cause(&errors)
                    );
                    assert!(
                        output.contains(WITNESS),
                        "scenario {case} did not complete: {output}"
                    );
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "actual-root price scenario {case} timed out"
                );
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
        return;
    }
    let selected_case = std::env::var(CASE).unwrap();
    assert!(
        ["false", "true"].contains(&selected_case.as_str()),
        "unknown exact price case"
    );

    for (fee, unknown) in [(REFUSED_CONFIG_FEE, false), (UNKNOWN_CONFIG_FEE, true)] {
        if unknown.to_string() != selected_case {
            continue;
        }
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch("admin-store-overlay");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = crate::root::test_plugins::application_store_settings(&directory);
        assert!(
            settings.is_object(),
            "the actual store settings are an object"
        );
        let operator = crate::distribution::rig::native_admin::bind_operator(
            &crate::root::test_plugins::trusted_config(&directory),
        );
        let mut document = json::json!({
            "providers": {},
            "listen_insecure_transport": served_plaintext(),
            "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
            "auth": { "chain": [], "admin_auth": [operator] },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        });
        document["plugins"] = plugins::config_document(&plugins::trusted_config(&directory));
        // The test binds the rate-card history itself (its own Store calls), so the served boot
        // binds no book; its limits are confirmed once that history is bound.
        let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
            crate::distribution::rig::native_admin::AdminServing::new(
                document.clone(),
                crate::root::test_plugins::trusted_config(&directory),
            )
            .without_overlay()
            .without_book(),
        )
        .await;
        let dir = directory.clone();
        let config_path = dir.join("config.yaml");
        let providers_path = dir.join("providers.yaml");
        std::fs::write(
            &config_path,
            busbar_contract::yaml::to_string(&document).unwrap(),
        )
        .unwrap();
        std::fs::write(&providers_path, "{}\n").unwrap();
        app.config_path = Some(config_path.clone());
        app.providers_path = Some(providers_path);
        // A document edit binds to the operator sources the installed generation was read from.
        app.document_source_fingerprints = Some(
            busbar_kernel::config::document_patch::SourceFingerprints::from_sources(
                &busbar_contract::yaml::to_string(&document).unwrap(),
                "{}\n",
            ),
        );

        let price_faults = PriceStoreFaults::new(false).await;
        crate::root::kernel::ROOT_CARD
            .keep_in_store(price_faults.core(), 103)
            .expect("actual rate history binds once");
        crate::root::kernel::ROOT_CARD
            .boot_in_store(None)
            .await
            .expect("actual rate history boots");
        let book = crate::root::kernel::ROOT_CARD
            .card_store()
            .expect("actual loaded card history")
            .clone();
        let _opening = book
            .entries()
            .into_iter()
            .find(|entry| llm_fee(&entry.card) == BASE_FEE)
            .expect("actual opening card");
        let candidate_tag = b'E';
        let activation_tag = b'S';
        price_faults.writes.lock().unwrap().clear();
        let overlay_faults = PriceStoreFaults::new(true).await;
        let overlay =
            busbar_kernel::config::overlay::OverlayStore::from_core(overlay_faults.core())
                .expect("actual Store overlay");
        app.overlay_path = Some(overlay.clone());
        let served = prepared.serve(app).await;
        let handle = Arc::clone(served.handle());
        let (addr, server, _served) = served.into_parts();
        let before = handle.load();
        overlay_faults
            .mode
            .store(if unknown { 2 } else { 1 }, Ordering::SeqCst);
        assert_eq!(put(addr, fee).await.status(), StatusCode::BAD_REQUEST);
        assert!(Arc::ptr_eq(&handle.load(), &before));
        assert_eq!(
            live_price(&book),
            LivePrice {
                fee: BASE_FEE,
                epoch: 0
            }
        );
        assert!(price_faults.attempts(candidate_tag).is_empty());
        assert!(price_faults.attempts(activation_tag).is_empty());
        server.abort();
    }
    println!("{WITNESS}");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_activation_and_canceled_handler_keep_the_old_generation_until_confirmation() {
    const WITNESS: &str = "actual rate activation assertions completed";
    const CASE: &str = "BUSBAR_ADMIN_PRICE_CASE";
    if std::env::var_os(CASE).is_none() {
        for case in &["only"] {
            struct Child(std::process::Child);
            impl Drop for Child {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            let name = std::thread::current()
                .name()
                .expect("exact test name")
                .to_string();
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CASE, case)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("start exact actual-root scenario"),
            );
            // The child's panic and the served node's warnings are on its stderr: drained while
            // it runs (a full pipe would stall it) and named on the failure's first line.
            let mut errors = child.0.stderr.take().unwrap();
            let errors = std::thread::spawn(move || {
                use std::io::Read;
                let mut text = String::new();
                errors.read_to_string(&mut text).map(|_| text)
            });
            let until = Instant::now() + Duration::from_secs(60);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    use std::io::Read;
                    let mut output = String::new();
                    child
                        .0
                        .stdout
                        .take()
                        .unwrap()
                        .read_to_string(&mut output)
                        .unwrap();
                    let errors = errors.join().unwrap().unwrap();
                    assert!(
                        status.success(),
                        "actual-root scenario {case} failed: {status}: {}\n--- stderr:\n{errors}\n--- stdout:\n{output}",
                        child_cause(&errors)
                    );
                    assert!(
                        output.contains(WITNESS),
                        "scenario {case} did not complete: {output}"
                    );
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "actual-root price scenario {case} timed out"
                );
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
        return;
    }
    let selected_case = std::env::var(CASE).unwrap();
    assert!(
        ["only"].contains(&selected_case.as_str()),
        "unknown exact price case"
    );
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("admin-store-overlay");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": served_plaintext(),
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["plugins"] = plugins::config_document(&plugins::trusted_config(&directory));
    // The test binds the rate-card history itself (its own Store calls), so the served boot
    // binds no book; its limits are confirmed once that history is bound.
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .without_book(),
    )
    .await;
    let dir = directory.clone();
    let config_path = dir.join("config.yaml");
    let providers_path = dir.join("providers.yaml");
    std::fs::write(
        &config_path,
        busbar_contract::yaml::to_string(&document).unwrap(),
    )
    .unwrap();
    std::fs::write(&providers_path, "{}\n").unwrap();
    app.config_path = Some(config_path.clone());
    app.providers_path = Some(providers_path);
    // A document edit binds to the operator sources the installed generation was read from.
    app.document_source_fingerprints = Some(
        busbar_kernel::config::document_patch::SourceFingerprints::from_sources(
            &busbar_contract::yaml::to_string(&document).unwrap(),
            "{}\n",
        ),
    );

    let price_faults = PriceStoreFaults::new(false).await;
    crate::root::kernel::ROOT_CARD
        .keep_in_store(price_faults.core(), 103)
        .expect("actual rate history binds once");
    crate::root::kernel::ROOT_CARD
        .boot_in_store(None)
        .await
        .expect("actual rate history boots");
    let book = crate::root::kernel::ROOT_CARD
        .card_store()
        .expect("actual loaded card history")
        .clone();
    let _opening = book
        .entries()
        .into_iter()
        .find(|entry| llm_fee(&entry.card) == BASE_FEE)
        .expect("actual opening card");
    let _candidate_tag = b'E';
    let activation_tag = b'S';
    price_faults.writes.lock().unwrap().clear();
    let overlay_faults = PriceStoreFaults::new(true).await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(overlay_faults.core())
        .expect("actual Store overlay");
    app.overlay_path = Some(overlay.clone());
    let served = prepared.serve(app).await;
    let handle = Arc::clone(served.handle());
    let (addr, server, _served) = served.into_parts();
    let before = handle.load();
    let before_limits = busbar_kernel::config::limits::installed();
    price_faults.tag.store(activation_tag, Ordering::SeqCst);
    price_faults.mode.store(3, Ordering::SeqCst);
    let pause = price_faults.pause.clone();
    // The admin request arrives through the native admin listener; aborting its caller drops
    // the connection mid-activation.
    let request = tokio::spawn(async move {
        reqwest::Client::new()
            .put(format!("http://{addr}/api/v1/admin/config/settings"))
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .body(price_edit(PENDING_ACTIVATION_FEE).to_string())
            .send()
            .await
    });
    tokio::time::timeout(COMPLETION_TIMEOUT, async {
        while !pause.entered() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("activation reached an actual Pending Store reply");
    assert!(Arc::ptr_eq(&handle.load(), &before));
    assert_eq!(
        live_price(&book),
        LivePrice {
            fee: BASE_FEE,
            epoch: 0
        }
    );
    assert_eq!(
        busbar_kernel::config::limits::installed().map(|limits| limits.request_body_max_bytes),
        before_limits
            .as_ref()
            .map(|limits| limits.request_body_max_bytes)
    );
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert!(Arc::ptr_eq(&handle.load(), &before));
    let queued = {
        let handle = handle.clone();
        tokio::spawn(async move {
            busbar_kernel::config::transaction::config_transaction::<
                _,
                _,
                busbar_core_admin::v1::contract::AdminError,
            >(&handle, |txn| Ok(txn.done(txn.app().config_version)))
            .await
        })
    };
    tokio::task::yield_now().await;
    assert!(
        !queued.is_finished(),
        "the canceled caller does not release its blocking task's guard"
    );
    pause.release();
    let version = tokio::time::timeout(COMPLETION_TIMEOUT, queued)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(version > before.config_version);
    assert!(!Arc::ptr_eq(&handle.load(), &before));
    assert_eq!(
        live_price(&book),
        LivePrice {
            fee: PENDING_ACTIVATION_FEE,
            epoch: 1
        }
    );
    let attempts = price_faults.attempts(activation_tag);
    assert!(
        !attempts.is_empty(),
        "the actual activation reached the backend"
    );
    assert!(
        attempts.iter().all(|attempt| attempt.0 == attempts[0].0),
        "both activation phases retain one price-entry key"
    );
    let mut phases: Vec<_> = attempts
        .iter()
        .map(|(_, bytes)| status_phase(bytes))
        .collect();
    phases.dedup();
    assert_eq!(
        phases,
        ["activating", "active"],
        "authorization is durable before final Active publication"
    );
    let submissions = price_faults.native_attempts.lock().unwrap().clone();
    let mut native_phases: Vec<_> = submissions
        .iter()
        .map(|(phase, _, _)| phase.clone())
        .collect();
    native_phases.dedup();
    assert_eq!(native_phases, phases);
    for phase in ["activating", "active"] {
        let bodies: Vec<_> = attempts
            .iter()
            .filter(|(_, bytes)| status_phase(bytes) == phase)
            .collect();
        assert!(!bodies.is_empty());
        assert!(
            bodies.iter().all(|body| *body == bodies[0]),
            "retries of {phase} retain their exact key/body"
        );
        let native: Vec<_> = submissions
            .iter()
            .filter(|(actual, _, _)| actual == phase)
            .collect();
        assert!(!native.is_empty());
        assert!(
            native.iter().all(|attempt| *attempt == native[0]),
            "retries of {phase} retain their native AttemptId and complete candidate fingerprint"
        );
    }
    assert_ne!(
        submissions.first().unwrap().1,
        submissions.last().unwrap().1,
        "distinct protocol transitions have distinct immutable native attempts"
    );
    let active = attempts.last().unwrap();
    assert_eq!(
        price_faults.read_value(&active.0).await,
        Some(active.1.clone())
    );
    assert_eq!(
        book.entries()
            .iter()
            .filter(|entry| llm_fee(&entry.card) == PENDING_ACTIVATION_FEE)
            .count(),
        1,
        "physical replay publishes one logical activation"
    );
    server.abort();
    println!("{WITNESS}");
}
#[tokio::test]
async fn callback_panics_preserve_one_coherent_published_price_generation() {
    const WITNESS: &str = "actual rate activation assertions completed";
    const CASE: &str = "BUSBAR_ADMIN_PRICE_CASE";
    if std::env::var_os(CASE).is_none() {
        for case in &["before", "after"] {
            struct Child(std::process::Child);
            impl Drop for Child {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            let name = std::thread::current()
                .name()
                .expect("exact test name")
                .to_string();
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CASE, case)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("start exact actual-root scenario"),
            );
            // The child's panic and the served node's warnings are on its stderr: drained while
            // it runs (a full pipe would stall it) and named on the failure's first line.
            let mut errors = child.0.stderr.take().unwrap();
            let errors = std::thread::spawn(move || {
                use std::io::Read;
                let mut text = String::new();
                errors.read_to_string(&mut text).map(|_| text)
            });
            let until = Instant::now() + Duration::from_secs(60);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    use std::io::Read;
                    let mut output = String::new();
                    child
                        .0
                        .stdout
                        .take()
                        .unwrap()
                        .read_to_string(&mut output)
                        .unwrap();
                    let errors = errors.join().unwrap().unwrap();
                    assert!(
                        status.success(),
                        "actual-root scenario {case} failed: {status}: {}\n--- stderr:\n{errors}\n--- stdout:\n{output}",
                        child_cause(&errors)
                    );
                    assert!(
                        output.contains(WITNESS),
                        "scenario {case} did not complete: {output}"
                    );
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "actual-root price scenario {case} timed out"
                );
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
        return;
    }
    let selected_case = std::env::var(CASE).unwrap();
    assert!(
        ["before", "after"].contains(&selected_case.as_str()),
        "unknown exact price case"
    );
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("admin-store-overlay");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": served_plaintext(),
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["plugins"] = plugins::config_document(&plugins::trusted_config(&directory));
    // The test binds the rate-card history itself (its own Store calls), so the served boot
    // binds no book; its limits are confirmed once that history is bound.
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .without_book(),
    )
    .await;
    let dir = directory.clone();
    let config_path = dir.join("config.yaml");
    let providers_path = dir.join("providers.yaml");
    std::fs::write(
        &config_path,
        busbar_contract::yaml::to_string(&document).unwrap(),
    )
    .unwrap();
    std::fs::write(&providers_path, "{}\n").unwrap();
    app.config_path = Some(config_path.clone());
    app.providers_path = Some(providers_path);
    // A document edit binds to the operator sources the installed generation was read from.
    app.document_source_fingerprints = Some(
        busbar_kernel::config::document_patch::SourceFingerprints::from_sources(
            &busbar_contract::yaml::to_string(&document).unwrap(),
            "{}\n",
        ),
    );

    let price_faults = PriceStoreFaults::new(false).await;
    crate::root::kernel::ROOT_CARD
        .keep_in_store(price_faults.core(), 103)
        .expect("actual rate history binds once");
    crate::root::kernel::ROOT_CARD
        .boot_in_store(None)
        .await
        .expect("actual rate history boots");
    let book = crate::root::kernel::ROOT_CARD
        .card_store()
        .expect("actual loaded card history")
        .clone();
    let _opening = book
        .entries()
        .into_iter()
        .find(|entry| llm_fee(&entry.card) == BASE_FEE)
        .expect("actual opening card");
    let candidate_tag = b'E';
    let _activation_tag = b'S';
    price_faults.writes.lock().unwrap().clear();
    let overlay_faults = PriceStoreFaults::new(true).await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(overlay_faults.core())
        .expect("actual Store overlay");
    app.overlay_path = Some(overlay.clone());
    let served = prepared.serve(app).await;
    let handle = Arc::clone(served.handle());
    let (addr, server, _served) = served.into_parts();

    if selected_case == "before" {
        let before = handle.load();
        let before_limits = busbar_kernel::config::limits::installed();
        overlay_faults.mode.store(4, Ordering::SeqCst);
        let response = put(addr, PRE_PUBLICATION_PANIC_FEE).await;
        let status = response.status();
        let response_body = response
            .text()
            .await
            .expect("actual callback-panic response body");
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "pre-publication callback response: {response_body}"
        );
        assert!(Arc::ptr_eq(&handle.load(), &before));
        assert_eq!(
            live_price(&book),
            LivePrice {
                fee: BASE_FEE,
                epoch: 0
            }
        );
        assert_eq!(
            busbar_kernel::config::limits::installed().map(|limits| limits.request_body_max_bytes),
            before_limits
                .as_ref()
                .map(|limits| limits.request_body_max_bytes)
        );
        assert!(price_faults.attempts(candidate_tag).is_empty());
        assert!(persist_root_async(Some(&overlay), &RootSettings::default())
            .await
            .is_err());
        overlay_faults.mode.store(0, Ordering::SeqCst);
        assert_eq!(reload(addr).await.status(), StatusCode::OK);
        assert_eq!(
            live_price(&book),
            LivePrice {
                fee: PRE_PUBLICATION_PANIC_FEE,
                epoch: 1
            }
        );
    } else {
        let before = handle.load();
        let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
        handle.on_apply(Box::new({
            let first = first.clone();
            let book = book.clone();
            let weak = Arc::downgrade(&handle);
            move |next| {
                assert!(Arc::ptr_eq(&weak.upgrade().unwrap().load(), next));
                assert_eq!(live_price(&book).fee, POST_PUBLICATION_PANIC_FEE);
                if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    weak.upgrade().unwrap().on_apply(Box::new(|_| {}));
                    panic!("injected post-publication applier panic");
                }
            }
        }));
        assert_eq!(
            put(addr, POST_PUBLICATION_PANIC_FEE).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(!Arc::ptr_eq(&handle.load(), &before));
        assert_eq!(
            live_price(&book),
            LivePrice {
                fee: POST_PUBLICATION_PANIC_FEE,
                epoch: 1
            }
        );
        assert_eq!(
            stored_fee(&overlay, &config_path).await,
            Some(POST_PUBLICATION_PANIC_FEE)
        );
        assert_eq!(
            put(addr, POST_PUBLICATION_PANIC_FEE).await.status(),
            StatusCode::OK
        );
        assert_eq!(live_price(&book).epoch, 1);
    }
    server.abort();
    println!("{WITNESS}");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LivePrice {
    fee: i64,
    epoch: u64,
}
fn status_phase(bytes: &[u8]) -> String {
    json::parse_value(bytes).expect("native price status JSON")["phase"]
        .as_str()
        .expect("native price status phase")
        .to_owned()
}
fn live_price(book: &crate::root::card_history::PriceTableStore) -> LivePrice {
    LivePrice {
        fee: llm_fee(&book.in_force().expect("actual active card")),
        epoch: book
            .node_history()
            .expect("actual published node history")
            .len()
            .saturating_sub(1) as u64,
    }
}
#[derive(Default)]
struct Pause {
    entered: AtomicBool,
    released: AtomicBool,
    waker: std::sync::Mutex<Option<std::task::Waker>>,
}
impl Pause {
    fn entered(&self) -> bool {
        self.entered.load(Ordering::SeqCst)
    }
    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        if let Some(waker) = self.waker.lock().unwrap().take() {
            waker.wake();
        }
    }
    async fn wait(&self) {
        self.entered.store(true, Ordering::SeqCst);
        std::future::poll_fn(|cx| {
            let mut waker = self.waker.lock().unwrap();
            if self.released.load(Ordering::SeqCst) {
                std::task::Poll::Ready(())
            } else {
                *waker = Some(cx.waker().clone());
                std::task::Poll::Pending
            }
        })
        .await
    }
}

struct PriceStoreFaults {
    inner: Arc<dyn PersistenceBackend>,
    core: std::sync::Mutex<Option<Arc<CoreStore>>>,
    overlay: bool,
    tag: AtomicU8,
    mode: AtomicU8,
    lost: AtomicBool,
    paused: AtomicBool,
    refuse_all_card_writes: AtomicBool,
    writes: std::sync::Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    native_attempts: std::sync::Mutex<Vec<(String, AttemptId, [u8; 32])>>,
    pause: Arc<Pause>,
}
impl PriceStoreFaults {
    async fn new(overlay: bool) -> Arc<Self> {
        let backend = Arc::new(Self {
            inner: crate::root::real_store::native_backend().await,
            core: Default::default(),
            overlay,
            tag: AtomicU8::new(0),
            mode: AtomicU8::new(0),
            lost: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            refuse_all_card_writes: AtomicBool::new(false),
            writes: Default::default(),
            native_attempts: Default::default(),
            pause: Arc::new(Pause::default()),
        });
        let core = crate::root::real_store::core_over(backend.clone()).await;
        *backend.core.lock().unwrap() = Some(core);
        backend
    }
    fn core(&self) -> Arc<CoreStore> {
        self.core
            .lock()
            .unwrap()
            .take()
            .expect("fixture core handed to its semantic owner once")
    }
    fn card_target(&self, address: &Address) -> bool {
        !self.overlay
            && address.namespace == busbar_kernel::governance::persistence::prices::PRICES.0
            && address.key.first() == Some(&self.tag.load(Ordering::SeqCst))
    }
    fn attempts(&self, tag: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.writes
            .lock()
            .unwrap()
            .iter()
            .filter(|(key, _)| key.first() == Some(&tag))
            .cloned()
            .collect()
    }
    async fn read_value(&self, key: &[u8]) -> Option<Vec<u8>> {
        let request = Arc::new(Read {
            dataset: self.inner.info().dataset,
            addresses: vec![Address {
                namespace: busbar_kernel::governance::persistence::prices::PRICES.0,
                key: key.to_vec(),
            }],
            time: None,
        });
        let ReadResult::Values { mut values, .. } = self.inner.read(request).await.unwrap() else {
            panic!("unconditioned native read")
        };
        values
            .remove(0)
            .map(|value| value.expose(&busbar_kernel::seal::lend()).clone())
    }
}
impl PersistenceBackend for PriceStoreFaults {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.inner.scan(request)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            if !self.overlay
                && self.mode.load(Ordering::SeqCst) == 2
                && self.lost.load(Ordering::SeqCst)
                && request
                    .addresses
                    .iter()
                    .any(|address| self.card_target(address))
            {
                return Err(Failure::Unavailable);
            }
            self.inner.read(request).await
        })
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            let price = candidate.candidate().mutations.iter().any(|m| matches!(m, Mutation::Put {address,..} if address.namespace == busbar_kernel::governance::persistence::prices::PRICES.0));
            let preparation = candidate.candidate().mutations.iter().any(|m| matches!(m, Mutation::Put {address,..} if address.namespace == busbar_kernel::governance::persistence::prices::PRICES.0 && address.key.first() == Some(&b'E')));
            let selected = candidate.candidate().mutations.iter().any(|m| matches!(m, Mutation::Put {address,..} if self.card_target(address) && (self.tag.load(Ordering::SeqCst) != b'S' || !preparation)));
            for mutation in &candidate.candidate().mutations {
                if let Mutation::Put { address, value } = mutation {
                    if address.namespace == busbar_kernel::governance::persistence::prices::PRICES.0
                        && ((preparation && address.key.first() == Some(&b'E'))
                            || (!preparation && address.key.first() == Some(&b'S')))
                    {
                        self.writes.lock().unwrap().push((
                            address.key.clone(),
                            value.expose(&busbar_kernel::seal::lend()).clone(),
                        ));
                    }
                }
            }
            if selected && self.tag.load(Ordering::SeqCst) == b'S' {
                let phase = candidate
                    .candidate()
                    .mutations
                    .iter()
                    .find_map(|mutation| match mutation {
                        Mutation::Put { address, value } if self.card_target(address) => {
                            Some(status_phase(value.expose(&busbar_kernel::seal::lend())))
                        }
                        _ => None,
                    })
                    .expect("the selected native activation has its exact status value");
                self.native_attempts.lock().unwrap().push((
                    phase,
                    candidate.candidate().id,
                    candidate.fingerprint(),
                ));
            }
            let mode = self.mode.load(Ordering::SeqCst);
            if (price && self.refuse_all_card_writes.load(Ordering::SeqCst))
                || ((selected || self.overlay) && mode == 1)
            {
                return Err(Failure::Refused);
            }
            let lose =
                (selected || self.overlay) && mode == 2 && !self.lost.swap(true, Ordering::SeqCst);
            let pause = selected && mode == 3 && !self.paused.swap(true, Ordering::SeqCst);
            let panic_after = self.overlay && mode == 4 && !self.lost.swap(true, Ordering::SeqCst);
            let result = self.inner.commit(candidate, key).await;
            if pause {
                self.pause.wait().await;
            }
            assert!(
                !(panic_after && result.is_ok()),
                "injected pre-publication actual native completion callback panic"
            );
            if lose && result.is_ok() {
                Err(Failure::Unknown)
            } else {
                result
            }
        })
    }
}
