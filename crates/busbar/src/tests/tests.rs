// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::root::cli::{
    config_override_notice, providers_override_notice, refused_crypto_line, resolve_config_path,
    signing_key_command_output, Argv,
};

/// The count read before the configuration (`WORKERS`, the non-Unix control runtime's size) is the
/// cores this process may use: a launcher's worker variables change nothing, and the
/// configuration's `advanced.worker_threads` sizes only the data plane, at boot
/// (`config::sections::data_workers_for`).
#[test]
fn the_boot_worker_count_is_the_cores_this_process_may_use() {
    const CHILD: &str = "BUSBAR_WORKER_CONFIG_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::the_boot_worker_count_is_the_cores_this_process_may_use"
        );
        let test_name = name.split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name])
            .env(CHILD, "1")
            .env("BUSBAR_WORKER_THREADS", "19")
            .env("TOKIO_WORKER_THREADS", "17")
            .output()
            .expect("run the config environment case in a fresh process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&format!("test {test_name} ... ok")),
            "{stdout}"
        );
        assert!(
            output.status.success(),
            "the config environment case passes: {stdout}"
        );
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "busbar-wtcfg-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.yaml");

    std::fs::write(
        &config_path,
        "providers: {}\nadvanced:\n  worker_threads: 5\n",
    )
    .unwrap();
    std::env::set_var(ENV_CONFIG, &config_path);
    assert_eq!(
        *WORKERS,
        config::sections::data_workers(),
        "neither BUSBAR_WORKER_THREADS, TOKIO_WORKER_THREADS nor the configured 5 (data plane only) sizes it"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_only_requested_matches_the_exact_flag_only() {
    for (arg, expected) in [
        ("--config-only", true),
        ("--safe-mode", false),
        ("--ignore-overlay", false),
        ("--config-only=true", false),
        ("--validate", false),
    ] {
        assert_eq!(Argv::parse([arg]).ignore_overlay, expected, "{arg}");
    }
    assert!(!Argv::parse(["--log", "--config-only"]).ignore_overlay);
    assert!(!Argv::parse(std::iter::empty::<&str>()).ignore_overlay);
}

#[test]
fn data_workers_share_the_certificate_and_key_resolved_for_the_bind() {
    use busbar_kernel::config::secret::SecretResolver;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let identity = busbar_contract::crypto::testing::rcgen::generate_simple_self_signed(vec![
        "localhost".into(),
    ])
    .unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reads);
    let resolver = SecretResolver::with_scoped_plugin(Box::new(move |module, _, _| {
        count.fetch_add(1, Ordering::Relaxed);
        let pem = match module {
            "certificate" => identity.cert.pem(),
            "key" => identity.signing_key.serialize_pem(),
            _ => {
                return Err(busbar_contract::secret::SecretRefused {
                    error_kind: busbar_contract::secret::codes::ERROR_KIND_INTERNAL,
                    text: "unexpected secret".into(),
                })
            }
        };
        Ok(pem.into_bytes().into())
    }));
    let tls = busbar_contract::yaml::from_str(
        "cert: {module: certificate, settings: {}}\nkey: {module: key, settings: {}}",
    )
    .unwrap();
    let bind = listener_tls("localhost", Some(&tls), &resolver, &["h2".into()]).unwrap();
    let workers = vec![bind.clone(); 4];
    assert!(workers
        .iter()
        .all(|worker| Arc::ptr_eq(&worker.security, &bind.security)));
    assert_eq!(reads.load(Ordering::Relaxed), 2);
}

#[test]
fn value_flag_parses_all_accepted_forms() {
    let config = |a: &[&str]| Argv::parse(a).config;
    let providers = |a: &[&str]| Argv::parse(a).providers;

    assert_eq!(
        config(&["--config", "/a/config.yaml"]),
        Some("/a/config.yaml".to_string())
    );

    assert_eq!(
        config(&["--config=/b/config.yaml"]),
        Some("/b/config.yaml".to_string())
    );

    assert_eq!(
        config(&["-c", "/c/config.yaml"]),
        Some("/c/config.yaml".to_string())
    );

    assert_eq!(
        config(&["-c", "/first", "--config", "/second"]),
        Some("/second".to_string())
    );

    assert_eq!(providers(&["--validate"]), None);
    assert_eq!(
        providers(&["--providers", "/p/providers.yaml"]),
        Some("/p/providers.yaml".to_string())
    );
}

#[test]
fn resolve_config_path_flag_wins() {
    assert_eq!(
        resolve_config_path(Some("/flag/config.yaml")),
        "/flag/config.yaml".to_string()
    );
}

#[test]
fn config_override_notice_fires_only_on_a_real_override() {
    let n = config_override_notice(Some("/flag.yaml"), Some("/env.yaml")).expect("notice");
    assert!(
        n.contains("/flag.yaml") && n.contains("/env.yaml"),
        "got {n}"
    );

    assert_eq!(
        config_override_notice(Some("/same.yaml"), Some("/same.yaml")),
        None
    );

    assert_eq!(config_override_notice(Some("/flag.yaml"), None), None);

    assert_eq!(config_override_notice(None, Some("/env.yaml")), None);
}

#[test]
fn providers_override_notice_names_both_only_on_a_real_override() {
    let n = providers_override_notice(Some("/flag.yaml"), Some("catalog.yaml")).expect("notice");
    assert!(
        n.contains("/flag.yaml") && n.contains("catalog.yaml") && n.contains("providers_file"),
        "the notice must name both the flag and the config's providers_file: {n}"
    );

    assert_eq!(providers_override_notice(Some("/flag.yaml"), None), None);

    assert_eq!(
        providers_override_notice(Some("catalog.yaml"), Some("catalog.yaml")),
        None
    );

    assert_eq!(providers_override_notice(None, Some("catalog.yaml")), None);
}

#[tokio::test(start_paused = true)]
async fn recv_shutdown_blocks_until_a_send_then_resolves() {
    let (tx, rx) = tokio::sync::broadcast::channel(1);
    let handle = tokio::spawn(recv_shutdown(rx));

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        !handle.is_finished(),
        "recv_shutdown must still be waiting with nothing sent on the channel"
    );

    tx.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), handle)
        .await
        .expect("recv_shutdown must resolve promptly once the channel fires")
        .unwrap();
}

#[tokio::test]
async fn shutdown_signal_blocks_when_no_signal_is_delivered() {
    let result =
        tokio::time::timeout(std::time::Duration::from_millis(200), shutdown_signal()).await;
    assert!(
        result.is_err(),
        "shutdown_signal must still be pending with no real signal delivered, not resolve as a no-op"
    );
}

#[cfg(unix)]
#[path = "native_listener.rs"]
pub(crate) mod native_listener;

#[cfg(unix)]
#[tokio::test]
async fn serve_listener_actually_serves_real_http_traffic() {
    native_listener::assert_real_http().await;
}

#[test]
fn signing_key_guidance_omits_secret() {
    let hex = busbar_kernel::boot::generate_signing_key_hex().expect("generate a signing key");
    assert_eq!(hex.len(), 64, "sanity: an ed25519 secret is 64 hex chars");

    let (stdout, stderr) = signing_key_command_output(&hex);

    assert_eq!(
        stdout, hex,
        "the secret must be printed verbatim on stdout for `> /run/secrets/...` capture"
    );

    assert!(
        !stderr.contains(&hex),
        "the stderr guidance must be secret-free — it must never embed the generated key"
    );

    assert!(
        stderr.contains("export BUSBAR_SIGNING_KEY=<paste-the-64-hex-key-printed-above>"),
        "the guidance must use a non-secret placeholder pointing at the stdout key"
    );
}

/// RELBIN: the third `--version` line says what the binary is. A distribution names itself and its linked
/// plugins; core alone names itself the core host with nothing linked. The release smoke parses this line.
#[test]
fn the_distribution_line_names_the_build_and_its_linked_plugins() {
    assert_eq!(
        distribution_text("busbar-default", "store-memory=busbar-store-memory secret-env=busbar-secret-env"),
        "distribution: busbar-default linked=2 store-memory=busbar-store-memory secret-env=busbar-secret-env"
    );
    assert_eq!(
        distribution_text("busbar", ""),
        "distribution: core-host package=busbar linked=0 (no plugin linked; plugins load from plugins.dir)"
    );
}

/// RELBIN: this crate's tests run in the default distribution (dist/default), so its own line names it and
/// its default planes, the memory store and the env/file secrets.
#[cfg(distribution_root)]
#[test]
fn the_default_distribution_says_so_in_its_version() {
    let line = distribution_line();
    assert!(
        line.starts_with("distribution: busbar-default linked="),
        "{line}"
    );
    for plugin in [
        "store-memory=busbar-store-memory",
        "secret-env=busbar-secret-env",
        "secret-file=busbar-secret-file",
        "plane-models-door=busbar-plane-models",
        "auth-admin-tokens=busbar-auth-admin-tokens",
    ] {
        assert!(
            line.split_whitespace().any(|w| w == plugin),
            "{plugin} not in {line}"
        );
    }
}

#[test]
fn build_info_line_format_is_locked() {
    let line = build_info_line();

    for key in [
        "profile=",
        "opt-level=",
        "lto=",
        "debug-assertions=",
        "pgo=",
        "target=",
        "target-cpu=",
        "target-features=",
        "codegen-units=",
        "receipt=",
        "package=",
        "manifest=",
        "source-commit=",
        "source-clean=",
    ] {
        assert!(
            line.contains(key),
            "build_info_line() must expose `{key}` — the build-provenance gate parses it. Got: {line}"
        );
    }

    for expected in [
        format!("profile={}", env!("BUSBAR_BUILD_PROFILE")),
        format!("debug-assertions={}", cfg!(debug_assertions)),
        format!("pgo={}", env!("BUSBAR_BUILD_PGO")),
    ] {
        assert!(
            line.split_ascii_whitespace().any(|field| field == expected),
            "{expected} missing from {line}"
        );
    }
}

#[test]
fn the_pgo_stamp_is_derived_only_from_the_flags_that_reached_the_compiler() {
    use crate::build_stamp::{flag_value, pgo_from_flags};

    assert!(pgo_from_flags(&["-Cprofile-use=/tmp/merged.profdata"]));
    assert!(pgo_from_flags(&["-C", "profile-use=/tmp/merged.profdata"]));
    assert!(pgo_from_flags(&[
        "-Cprofile-use=/tmp/merged.profdata",
        "-Ctarget-cpu=native"
    ]));

    assert!(!pgo_from_flags(&[]));
    assert!(!pgo_from_flags(&["-Ctarget-cpu=native", "-Clto=fat"]));
    assert!(
        !pgo_from_flags(&["-Cprofile-generate=/tmp/prof"]),
        "the training build writes a profile, it does not consume one"
    );
    assert!(!pgo_from_flags(&[
        "-Cprofile-generate=/tmp/profile-use-training"
    ]));
    assert!(!pgo_from_flags(&["--cfg", "profile-use"]));

    let _: fn(&[&str]) -> bool = pgo_from_flags;
    for asserted in ["1", "true", "yes", "BUSBAR_PGO=1"] {
        assert!(
            !pgo_from_flags(&[asserted]),
            "an asserted value ({asserted}) is not a compiler flag and must not read as PGO"
        );
    }

    let flags = ["-Cprofile-use=/tmp/m.profdata", "-Ctarget-feature=+lse"];
    assert_eq!(
        flag_value(&flags, "target-feature").as_deref(),
        Some("+lse")
    );
    assert_eq!(flag_value(&flags, "target-cpu"), None);
    assert_eq!(flag_value(&flags, "lto"), None);
}

/// TIER-HARNESS (2A-sec): a tier build (busbar-release sets BUSBAR_RELEASE_BUILD on every engine cargo build)
/// that enables `test-harness` is refused by the build script with a message naming the feature and the
/// variable; a harness build outside a tier (the conformance gate, the test archives) and a tier build without
/// the harness are not. An empty value is unset. The build script runs the same function on cargo's
/// CARGO_FEATURE_TEST_HARNESS and the variable, and panics on a refusal.
#[test]
fn a_tier_build_refuses_the_test_harness() {
    use crate::release_guard::{harness_refusal, RELEASE_BUILD_ENV};

    assert_eq!(RELEASE_BUILD_ENV, "BUSBAR_RELEASE_BUILD");
    for tier in ["1", "qa", "main", "rc", "final", "nightly"] {
        let refusal = harness_refusal(true, Some(tier))
            .unwrap_or_else(|| panic!("a tier build ({tier}) with test-harness must be refused"));
        assert!(refusal.contains("test-harness"), "{refusal}");
        assert!(refusal.contains(RELEASE_BUILD_ENV), "{refusal}");
        assert_eq!(harness_refusal(false, Some(tier)), None, "{tier}");
    }
    assert_eq!(
        harness_refusal(true, None),
        None,
        "the harness build itself"
    );
    assert_eq!(
        harness_refusal(true, Some("")),
        None,
        "an empty value is unset"
    );
    assert_eq!(harness_refusal(false, None), None);

    let script = include_str!("../../build.rs");
    for wired in [
        "include!(\"src/tests/release_guard.rs\")",
        "harness_refusal(",
        "env::var_os(\"CARGO_FEATURE_TEST_HARNESS\")",
        "env::var(RELEASE_BUILD_ENV)",
        "panic!(\"{refusal}\")",
    ] {
        assert!(
            script.contains(wired),
            "build.rs does not run the refusal: {wired}"
        );
    }
}

#[test]
fn a_flag_value_is_the_last_one_passed_under_its_exact_name() {
    use crate::build_stamp::flag_value;
    assert_eq!(
        flag_value(
            &["-Ctarget-cpu=native", "-Ctarget-cpu=x86-64"],
            "target-cpu"
        )
        .as_deref(),
        Some("x86-64"),
        "rustc takes the last of a repeated option"
    );
    assert_eq!(
        flag_value(&["-Clinker-plugin-lto=/usr/lib/LLVMgold.so"], "lto"),
        None,
        "another option whose name ends in the one asked for is not it"
    );

    assert_eq!(
        flag_value(&["-C", "lto=fat"], "lto").as_deref(),
        Some("fat")
    );
    assert_eq!(
        flag_value(&["-Ctarget-cpu=native"], "target-cpu").as_deref(),
        Some("native")
    );
    assert_eq!(flag_value(&["-Clto"], "lto").as_deref(), Some("fat"));
    assert_eq!(flag_value(&["-C", "lto"], "lto").as_deref(), Some("fat"));
    assert_eq!(
        flag_value(&["-Clto", "-Clto=thin"], "lto").as_deref(),
        Some("thin")
    );
    assert_eq!(
        flag_value(
            &["-Ctarget-feature=+sse2", "-C", "target-feature=+avx,-sse2"],
            "target-feature"
        )
        .as_deref(),
        Some("+sse2,+avx,-sse2"),
        "rustc combines target-feature options in order, with later entries overriding earlier ones"
    );
    assert_eq!(
        flag_value(&["--cfg", "target-cpu=native"], "target-cpu"),
        None
    );
}

struct BookDir(std::path::PathBuf);

impl BookDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "busbar-boot-book-{tag}-{}-{}",
            std::process::id(),
            {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                format!(
                    "{}-{}-{}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos()),
                    line!(),
                    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                )
            }
        ));
        std::fs::create_dir_all(&path).expect("the fixture directory is creatable");
        BookDir(path)
    }

    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for BookDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(distribution_root)]
#[tokio::test]
async fn the_boot_path_keeps_its_journal_in_the_store_with_a_configured_directory() {
    const CHILD: &str = "BUSBAR_JOURNAL_DIRECTORY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::the_boot_path_keeps_its_journal_in_the_store_with_a_configured_directory"
        );
        let test_name = name.split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name])
            .env(CHILD, "1")
            .output()
            .expect("run the journal directory case in a fresh process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&format!("test {test_name} ... ok")),
            "{stdout}"
        );
        assert!(
            output.status.success(),
            "the journal directory case passes: {stdout}"
        );
        return;
    }
    crate::dist_root_install::install();
    use busbar_kernel_wal::RecordClass;

    let dir = BookDir::new("real-path");
    assert!(
        dir.entries().is_empty(),
        "the fixture directory starts empty, or nothing below is evidence of anything"
    );

    std::env::set_var("BUSBAR_DATA_DIR", &dir.0);

    let store_module = crate::root::test_plugins::linked_store_module();
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "store": { "module": store_module },
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let rules =
        Arc::new(root::door_steps::Rules::default()) as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the production root builds the app and opens its real store through the ABI");
    limits.stage_boot();
    let book = root::boot::book(&app, "test-store")
        .await
        .expect("the boot book opens");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }

    let (on_disk, journal) = {
        let durability = book
            .durability
            .lock()
            .expect("the book's lock is unpoisoned");
        (durability.on_disk(), durability.journal.clone())
    };
    let first_record = journal
        .read_records(root::durability::tests::BUDGET)
        .await
        .expect("the configured Store reads its verified journal");

    assert!(!on_disk, "the configured Store owns journal persistence");
    assert_eq!(
        dir.entries(),
        [busbar_kernel::persistence::node_identity::FILE],
        "boot keeps only its stable node identity locally"
    );
    assert!(book.durability.lock().unwrap().durable_in_store());
    assert_eq!(
        first_record.iter().map(|r| r.class).collect::<Vec<_>>(),
        vec![RecordClass::Bootstrap],
        "the keyset's Bootstrap, and no money record, is on the chain when the boot hands the \
         journal over"
    );
}

#[tokio::test]
async fn the_boot_book_ships_its_records_to_the_configured_store() {
    use busbar_kernel_wal::RecordClass;
    let dir = BookDir::new("ships");
    let fixture = root::durability::tests::NativeFixture::new(7).await;
    root::kernel::ROOT_RATE_CARD
        .keep_in_store(fixture.core.clone(), 7)
        .expect("the price owner binds the journal's actual configured CoreStore");
    let token = root::kernel::new_kernel().durability_token();
    let durability = root::boot::compose_book(
        fixture.journal.clone(),
        &fixture.identity().await,
        7,
        1_700_000_000,
        &token,
    )
    .await
    .expect("the boot journal composes over its native Store");
    durability
        .journal
        .flush()
        .await
        .expect("the Store confirms Bootstrap");
    let replayed = fixture
        .journal
        .read_records(root::durability::tests::BUDGET)
        .await
        .expect("the actual native Store reads its confirmed records");
    assert_eq!(
        replayed.iter().map(|r| r.class).collect::<Vec<_>>(),
        vec![RecordClass::Bootstrap],
        "exactly the keyset's Bootstrap is on the chain"
    );
    assert_eq!(replayed[0].node, 7, "the Store keeps this node's Bootstrap");
    assert!(
        dir.entries().is_empty(),
        "Store persistence creates no local journal"
    );
}

#[tokio::test]
async fn no_configured_directory_still_opens_nothing_and_writes_nothing() {
    let unnamed = BookDir::new("unnamed");
    let fixture = root::durability::tests::NativeFixture::new(7).await;
    root::kernel::ROOT_RATE_CARD
        .keep_in_store(fixture.core.clone(), 7)
        .expect("the price owner binds the journal's actual configured CoreStore");
    let token = root::kernel::new_kernel().durability_token();
    let durability = root::boot::compose_book(
        fixture.journal.clone(),
        &fixture.identity().await,
        7,
        1_700_000_000,
        &token,
    )
    .await
    .expect("a Store-backed journal composes without a directory");
    assert!(
        !durability.on_disk(),
        "no data directory means no journal on disk"
    );
    assert_eq!(
        unnamed.entries(),
        Vec::<String>::new(),
        "no unrequested local state"
    );
    durability
        .journal
        .flush()
        .await
        .expect("the Store confirms the boot's records");
    assert!(
        !fixture
            .journal
            .read_records(root::durability::tests::BUDGET)
            .await
            .expect("read the Store's originals")
            .is_empty(),
        "without a directory the records remain durable in the configured Store"
    );
}

#[tokio::test]
async fn the_boot_book_binds_the_store_keyset_and_refuses_a_mismatched_store_key() {
    const CHILD: &str = "BUSBAR_NATIVE_KEYSET_FIXTURE_CHILD";
    const TEST: &str =
        "tests::the_boot_book_binds_the_store_keyset_and_refuses_a_mismatched_store_key";
    const WITNESS: &str = "native keyset fixture entered";
    if std::env::var_os(CHILD).is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(CHILD, "1")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains(WITNESS),
            "{stdout}\n{stderr}"
        );
        return;
    }
    println!("{WITNESS}");

    use busbar_kernel::persistence::{
        boot_identity::{BootIdentity, INSTANCE, KEYSET_SCHEMA},
        journal::{BufferBudget, RuntimeJournal},
        scoped::{Expected, Mutation, Outcome, Predicate, Request, ScopedStore},
    };
    let token = root::kernel::new_kernel().durability_token();
    let dir = BookDir::new("keyset");
    let core = crate::root::real_store::core().await;
    let identity = BootIdentity::new(core.clone()).unwrap();
    root::kernel::ROOT_RATE_CARD
        .keep_in_store(core.clone(), 7)
        .expect("native card owner");
    root::kernel::ROOT_RATE_CARD.rate_card_applied(&Default::default(), "keyset fixture");
    let budget = BufferBudget {
        records: 65536,
        bytes: 64 * 1024 * 1024,
    };
    let first = root::boot::compose_book(
        RuntimeJournal::open(core.clone(), 7, budget).await.unwrap(),
        &identity,
        7,
        1_700_000_000,
        &token,
    )
    .await
    .unwrap();
    let key_id = first.record.signing_key_id().unwrap().to_string();
    assert!(root::durability::keyset_of(&first.record)
        .get(&key_id)
        .is_some());
    let seed = root::durability::stored_keyset(&identity)
        .await
        .unwrap()
        .unwrap();
    first.journal.flush().await.unwrap();
    drop(first);
    let restarted = root::boot::compose_book(
        RuntimeJournal::open(core.clone(), 7, budget).await.unwrap(),
        &identity,
        7,
        1_700_000_001,
        &token,
    )
    .await
    .unwrap();
    assert_eq!(restarted.record.signing_key_id(), Some(key_id.as_str()));
    assert!(restarted.keeps_chain());
    assert_eq!(
        restarted
            .chain()
            .await
            .unwrap()
            .unwrap()
            .iter()
            .filter(|r| r.class == busbar_kernel_wal::RecordClass::Bootstrap)
            .count(),
        1
    );
    assert!(dir.entries().is_empty());
    restarted.journal.flush().await.unwrap();
    drop(restarted);
    let legacy = dir.0.join("deployment-keyset");
    std::fs::write(&legacy, seed.as_bytes()).unwrap();
    let records = ScopedStore::host_private(core.clone(), INSTANCE, [KEYSET_SCHEMA]).unwrap();
    let corrupt = Request {
        op: records.record_op().await.unwrap(),
        predicates: vec![Predicate {
            schema: KEYSET_SCHEMA.into(),
            key: b"deployment".to_vec(),
            expected: Expected::Exact(busbar_contract::Secret::new(seed.as_bytes().to_vec())),
        }],
        mutations: vec![Mutation::Put {
            schema: KEYSET_SCHEMA.into(),
            key: b"deployment".to_vec(),
            value: busbar_contract::Secret::new("11".repeat(32).into_bytes()),
        }],
    };
    assert!(matches!(
        records.conditional_native(&corrupt).await.unwrap(),
        Outcome::Applied
    ));
    let refused = root::boot::compose_book(
        RuntimeJournal::open(core, 7, budget).await.unwrap(),
        &identity,
        7,
        1_700_000_002,
        &token,
    )
    .await
    .unwrap_err();
    assert!(
        refused.starts_with("KeysetMissing: the journal the configured store keeps"),
        "{refused}"
    );
    assert_eq!(std::fs::read(&legacy).unwrap(), seed.as_bytes());
}

#[cfg(distribution_root)]
#[tokio::test]
async fn one_seal_after_two_reloads() {
    const CHILD: &str = "BUSBAR_JOURNAL_RELOAD_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(module_path!(), "::one_seal_after_two_reloads");
        let test_name = name.split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name])
            .env(CHILD, "1")
            .output()
            .expect("run the journal reload case in a fresh process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&format!("test {test_name} ... ok")),
            "{stdout}"
        );
        assert!(
            output.status.success(),
            "the journal reload case passes: {stdout}"
        );
        return;
    }
    crate::dist_root_install::install();
    use busbar_kernel_wal::RecordClass;

    let dir = BookDir::new("two-reloads");
    std::env::set_var("BUSBAR_DATA_DIR", &dir.0);
    let store_module = crate::root::test_plugins::linked_store_module();
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "store": { "module": store_module },
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let rules =
        Arc::new(root::door_steps::Rules::default()) as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (boot, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the production root builds the app and opens its real store through the ABI");
    limits.stage_boot();
    let book = root::boot::book(&boot, "test-store")
        .await
        .expect("the boot book opens");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let store = boot
        .governance
        .clone()
        .expect("a boot resolves the store its book opens over");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the unchanged product deployment resolves for the first reload");
    let (first, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        Some(&boot),
        &rules,
    )
    .await
    .expect("the first product reload builds over the prior generation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the unchanged product deployment resolves for the second reload");
    let (second, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        Some(&first),
        &rules,
    )
    .await
    .expect("the second product reload builds over the prior generation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }

    assert!(
        Arc::ptr_eq(
            second.governance.as_ref().expect("a reload keeps a store"),
            &store
        ),
        "a reload reopened the store: Book is boot-only, and the generation must carry the store \
         the boot opened"
    );

    let (signing_fingerprint, journal) = {
        let durability = book
            .durability
            .lock()
            .expect("the book's lock is unpoisoned");
        let keyset = root::durability::keyset_of(&durability.record);
        let key_id = durability.record.signing_key_id().expect("the book signs");
        let key = keyset
            .get(key_id)
            .expect("the keyset holds the signing key");
        (
            root::keyset::fingerprint_of(key),
            durability.journal.clone(),
        )
    };
    let records = journal
        .read_records(root::durability::tests::BUDGET)
        .await
        .expect("the configured Store reads its verified journal");
    let mut openings = records.iter().filter(|r| r.class == RecordClass::Bootstrap);
    let opening = openings.next().expect("the boot sealed its keyset");
    assert!(
        openings.next().is_none(),
        "two reloads must leave exactly the boot's one sealed opening on the book's chain"
    );
    assert_eq!(
        root::keyset::bootstrap_fingerprint(&opening.body),
        Some(signing_fingerprint),
        "the surviving Bootstrap seals the bound signing key"
    );
}

/// The crate root denies `dead_code`, `unused_imports` and `unused_macros` outside tests. An
/// item-level `allow` or `expect` naming one of them would silence that, so every such escape in
/// this crate's source, build script and generators is listed here by file, and each listed one is
/// test-only. A new site fails this test; adding one to the list needs owner review.
#[test]
fn no_dead_code_escape_outside_the_listed_test_only_sites() {
    // No site is listed: LR-135 forbids every dead_code/unused escape, generated code included.
    const LISTED: &[(&str, usize)] = &[];
    let lints = ["dead_code", "unused_imports", "unused_macros"];
    let escapes = ["allow(", "expect("];
    let krate = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/busbar");
    let mut files = vec![krate.join("build.rs")];
    let mut dirs = vec![krate.join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("read the busbar source tree") {
            let path = entry.expect("read a source entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    let mut found = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).expect("read a source file");
        let count = text
            .lines()
            .filter(|l| {
                escapes.iter().any(|e| l.contains(e)) && lints.iter().any(|n| l.contains(n))
            })
            .count();
        let rel = path
            .strip_prefix(&krate)
            .expect("under the crate")
            .to_string_lossy()
            .replace('\\', "/");
        let listed = LISTED
            .iter()
            .find(|(f, _)| *f == rel)
            .map_or(0, |(_, n)| *n);
        if count != listed {
            found.push(format!("{rel}: {count} escape lines, {listed} listed"));
        }
    }
    assert!(found.is_empty(), "dead-code escapes changed: {found:?}");
}

/// BOOT-130: the `store.module` plugin-preflight refusal, built once in
/// `busbar-kernel` preflight, as `bootstrap_store_inputs` returns it.
const STORE_MODULE_EXAMPLE_REFUSAL: &str = "store.module: 'example' requires the plugin subsystem, \
     but plugins.enabled is false (the default). Set plugins.enabled: true and place the signed \
     'example' store plugin tarball in the plugins directory ('plugins'). The published binary links no store of its own: store.module selects a plugin of kind store by name.";

#[test]
fn store_boot_refusal_passes_the_store_module_refusal_through() {
    assert_eq!(
        store_boot_refusal(false, STORE_MODULE_EXAMPLE_REFUSAL.to_owned()),
        STORE_MODULE_EXAMPLE_REFUSAL,
        "a plugin-preflight refusal is not a Store overlay anchor failure: an ordinary boot \
         prints the store.module instruction byte for byte"
    );
}

#[test]
fn store_boot_refusal_transition_does_not_leak_the_store_module_refusal() {
    let refusal = store_boot_refusal(true, STORE_MODULE_EXAMPLE_REFUSAL.to_owned());
    assert_eq!(refusal, "principal transition base Store opening refused");
    assert!(
        !refusal.contains(STORE_MODULE_EXAMPLE_REFUSAL),
        "a principal transition summary carries no inner detail"
    );
}

#[test]
fn admitted_min3_store_refusal_goes_through_store_boot_refusal() {
    let source: String = include_str!("../main.rs")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let call_site = concat!(
        "die(store_boot_refusal(",
        "principal_transition.is_some(),error))"
    );
    assert_eq!(
        source.matches(call_site).count(),
        1,
        "the admitted MIN-3 store boot refusal must be printed through store_boot_refusal"
    );
    let false_prefix: String = concat!("base Store overlay ", "anchor")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert_eq!(
        source.matches(false_prefix.as_str()).count(),
        0,
        "no boot refusal may carry the 'base Store overlay anchor' prefix: the inner error \
         already names its own subject"
    );
}

/// #172 (the FIPS backend's power-on self-test gates boot), as the PM chose it on 20 Nov (option A,
/// SPEED-BOOT): the self-test is started first, on its own thread, and boot joins its verdict
/// before any crypto use and before any listener. The crypto facade holds every call that reaches
/// the backend until the verdict is a pass (busbar-crypto `power_on`, pinned by its own tests); this
/// pins `main`'s side: the start comes first, the explicit join refuses the boot on a failure with
/// the same `die`, every early exit joins before it exits, and the serving path joins before the
/// trust store, the node draw and the listeners.
#[test]
fn main_runs_the_crypto_self_test_before_anything_else() {
    // Comment lines are not code: `main` explains its first call in a comment line inside its body.
    let source: String = include_str!("../main.rs")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    let head = concat!(
        "fnmain(){",
        "busbar_contract::crypto::power_on::start(self_test_failed);"
    );
    assert!(
        source.contains(head),
        "main must start the crypto power-on self-test first, before anything touches crypto \
         (#172)"
    );
    let failed = concat!(
        "fnself_test_failed(e:busbar_contract::crypto::Error)->!{",
        "die(e)"
    );
    assert!(
        source.contains(failed),
        "a failed self-test seen by any crypto call must refuse the boot with the same die"
    );
    let join = concat!(
        "fnself_test_passed(){",
        "ifletErr(e)=busbar_contract::crypto::power_on::passed(){",
        "die(e);"
    );
    assert!(
        source.contains(join),
        "the boot's join must refuse to boot on a failed self-test (#172)"
    );
    let at = |needle: &str| {
        source
            .find(needle)
            .unwrap_or_else(|| panic!("main.rs no longer contains `{needle}`"))
    };
    let main_at = at("fnmain(){");
    let run_at = at("asyncfnrun(");
    for exit in [
        "early_cli_flags(){self_test_passed();",
        "root::cli::Parsed::Exit(code)=>{self_test_passed();",
        "root::cli::Parsed::Validate=>{self_test_passed();",
    ] {
        assert!(
            source[main_at..].contains(exit),
            "main must join the self-test before it exits through `{exit}`"
        );
    }
    let joined = run_at
        + source[run_at..]
            .find("self_test_passed();")
            .expect("run must join the self-test before it serves");
    for after in [
        "door::node()",
        "install_trust_store(",
        "serve_thread_per_core(",
        "serve_listener(",
    ] {
        let first = at(after);
        assert!(
            joined < first,
            "the self-test must be joined before the first `{after}` in main.rs"
        );
    }
}

#[test]
fn store_boot_refusal_passes_the_inner_error_through_on_an_ordinary_boot() {
    let inner = "plugins.fetch failed:\n  - sha256 mismatch: expected 11, got 22 (not written)";
    assert_eq!(
        store_boot_refusal(false, inner.to_owned()),
        inner,
        "an ordinary boot prints the inner error unchanged: it already names its own subject, \
         and a plugin download is not a Store overlay anchor"
    );
}

#[test]
fn store_boot_refusal_prints_the_context_alone_under_a_principal_transition() {
    assert_eq!(
        store_boot_refusal(true, "plugins.fetch failed:\n  - secret detail".to_owned()),
        "principal transition base Store opening refused",
        "a principal transition summary carries no inner detail"
    );
}

/// #428: on dev no plane states a CLI row, so the stdio trigger was unreachable. Core's own
/// `--stdio` selects line serving through `main`'s CLI path on every build, and nothing else does
/// (WP1-GAP r3 §1.3).
#[test]
fn stdio_selects_line_serving_through_mains_cli_path() {
    assert!(line_serve_requested(&Argv::parse(["--stdio"])));
    assert!(!line_serve_requested(&Argv::parse(Vec::<String>::new())));
    assert!(!line_serve_requested(&Argv::parse(["--plane-a-stdio"])));
}

#[path = "openapi_evolution.rs"]
mod openapi_evolution;

/// DOCS160-GUARD: every docs term exists in what the 1.6.0 binary declares.
#[path = "docs_terms.rs"]
mod docs_terms;

/// FINISH-g4-plugin-login T6: the docs say native hosted sign-in is served.
#[path = "hosted_login_docs.rs"]
mod hosted_login_docs;

/// XC-F07, XC-F09: the configuration reference names the catalog launcher variable and the
/// verify-only signing keys default.
#[path = "configuration_reference_docs.rs"]
mod configuration_reference_docs;

/// The CHANGELOG's pointer sentence names pages and anchors that exist.
#[path = "changelog_pointer_links.rs"]
mod changelog_pointer_links;

/// SDK rc.2 M2: the docs do not state the retired price-required refusal.
#[path = "docs_unpriced_rule.rs"]
mod docs_unpriced_rule;

/// A8 (the engine side of D8; busbar-engine-fips FIPS-EVIDENCE §4): `--validate` names every crypto
/// algorithm the linked backend refuses, by the names the backend's refusals carry, in `alg::ALL`
/// order. A backend that refuses nothing (the software backend) adds no line. `EXTERNAL_PLUGINS` is
/// not a refused feature (owner rule, 1 Dec): a FIPS build loads the third-party plugins
/// `plugins.trust` admits and names each as not Busbar-FIPS-attested, so it is never on this line.
#[test]
fn validate_names_the_crypto_features_the_linked_backend_refuses() {
    use busbar_contract::crypto::alg;
    assert_eq!(refused_crypto_line("software", |_| true), None);

    // A FIPS-style deny list: MD5, RSA-OAEP-SHA1 and DTLS-SRTP refused.
    let denied = [alg::MD5, alg::RSA_OAEP_SHA1, alg::DTLS_SRTP];
    let line = refused_crypto_line("fips", |name| !denied.contains(&name))
        .expect("a backend that refuses features names them");
    assert_eq!(
        line,
        "  crypto:    fips refuses MD5, RSA_OAEP_SHA1, DTLS_SRTP \
         (a configured feature that needs one is refused when it is used)"
    );
    assert!(!line.contains("EXTERNAL_PLUGINS"), "{line}");
    for name in alg::ALL.iter().filter(|name| !denied.contains(*name)) {
        assert!(
            !line.contains(&format!(" {name},")),
            "{name} is supported: {line}"
        );
    }

    // A backend that admits no external plugin but refuses no algorithm says nothing.
    assert_eq!(
        refused_crypto_line("stub", |name| name != "EXTERNAL_PLUGINS"),
        None
    );

    // The linked backend: the line is exactly what the facade's own answers give.
    let linked = refused_crypto_line(
        busbar_contract::crypto::BACKEND,
        busbar_contract::crypto::supports,
    );
    let refuses_any = alg::ALL
        .iter()
        .any(|name| !busbar_contract::crypto::supports(name));
    assert_eq!(linked.is_some(), refuses_any, "{linked:?}");
}

// ---- PD-ERR2B: BUSBAR-9011 (signing-key generation) and BUSBAR-9009 (signal handlers) ----

/// BUSBAR-9011: when the OS entropy source is unavailable, `--generate-signing-key` prints
/// nothing on stdout, names the code on stderr and exits non-zero; with entropy it prints the key
/// and no code.
#[test]
fn an_unavailable_entropy_source_fails_generate_signing_key_with_busbar_9011() {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::root::cli::generate_signing_key_with(
        || Err("entropy source unavailable".to_string()),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 1, "a non-zero exit");
    assert!(out.is_empty(), "nothing printed on stdout");
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains("BUSBAR-9011"), "{err}");
    assert!(err.contains("entropy source unavailable"), "{err}");
    assert!(err.starts_with("[error] BUSBAR-9011"), "{err}");
    assert_eq!(
        err.lines().count(),
        1,
        "one coded line and nothing else: {err}"
    );
    assert!(
        !err.contains("signing_key"),
        "no wiring guidance for a key never minted: {err}"
    );

    // The negative half: with entropy the command prints the key and never names BUSBAR-9011.
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code =
        crate::root::cli::generate_signing_key_with(|| Ok("ab".repeat(32)), &mut out, &mut err);
    assert_eq!(code, 0);
    assert_eq!(String::from_utf8(out).unwrap().trim(), "ab".repeat(32));
    let err = String::from_utf8(err).unwrap();
    assert!(!err.contains("BUSBAR-9011"), "{err}");
    assert!(!err.contains("[error]"), "{err}");
    assert!(err.contains("signing_key"), "the wiring guidance: {err}");
}

/// BUSBAR-9011's negative case over the REAL key source `--generate-signing-key` wires
/// (`busbar_kernel::boot::generate_signing_key_hex`): on a host with working entropy it mints a
/// 64-hex ed25519 secret, a fresh one each time, so the command never reaches the 9011 branch.
#[test]
fn the_real_entropy_source_mints_a_fresh_key_without_busbar_9011() {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::root::cli::generate_signing_key_with(
        busbar_kernel::boot::generate_signing_key_hex,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0);
    let key = String::from_utf8(out).unwrap().trim().to_string();
    assert_eq!(key.len(), 64, "{key}");
    assert!(key.bytes().all(|b| b.is_ascii_hexdigit()), "{key}");
    assert!(!String::from_utf8(err).unwrap().contains("BUSBAR-9011"));
    let again = busbar_kernel::boot::generate_signing_key_hex().expect("working entropy");
    assert_ne!(again, key, "a fresh secret each run");
}

/// BUSBAR-9009: a signal handler that fails to register is logged with the code and parks that
/// branch forever (the other signals still drain); one that registers is awaited and logs nothing.
#[tokio::test]
async fn a_signal_handler_that_fails_to_register_logs_busbar_9009_and_parks() {
    #[derive(Clone, Default)]
    struct Printed(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Printed {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let printed = Printed::default();
    let writer = printed.clone();
    let _logs = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_target(false)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish(),
    );
    tracing::callsite::rebuild_interest_cache();
    let lines = || {
        String::from_utf8(printed.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains("diag=BUSBAR-9009"))
            .count()
    };
    let installed: std::io::Result<u8> = Ok(7);
    super::await_signal(installed, "test handler", "TEST", |n| async move {
        assert_eq!(n, 7);
    })
    .await;
    assert_eq!(lines(), 0, "a registered handler logs nothing");
    let failed: std::io::Result<u8> = Err(std::io::Error::other("no handler for you"));
    let parked = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        super::await_signal(failed, "test handler", "TEST", |_| async {}),
    )
    .await;
    assert!(parked.is_err(), "the failed branch parks forever");
    assert_eq!(lines(), 1, "logged once with the code");
}
