// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! END-TO-END CLI regression tests for `busbar --validate` and `busbar --list-plugins`, driving the
//! REAL binary (`CARGO_BIN_EXE_busbar`) against generated config + plugin-tarball fixtures. These
//! pin the three hard 1.5.0 acceptance properties at the outermost surface:
//!
//! 1. FAIL-CLOSED: a bad config.yaml or ANY bad/conflicting plugin manifest exits 1 with a loud,
//!    named error (never a partial success).
//! 2. `--validate` validates EVERYTHING (config + every plugin manifest + store resolution) with
//!    zero side effects and matches boot behavior (it runs the same shared preflight).
//! 3. `--list-plugins` is a MANIFEST-ONLY inventory: correct per-plugin status, and it must
//!    succeed (exit 0) even over a directory of untrusted/invalid artifacts, proving nothing is
//!    loaded from listing.
//!
//! Each test gets an isolated temp workspace (its own config/providers/plugins), so no test shares
//! or mutates process-global state.

use crate::common;

/// The public benchmark's busbar deployment, byte for byte as the benchmarking repository ships it
/// (`gateways/busbar/{config,providers}.gen.yaml.tmpl` at 725ded1e0d; it may not be changed): a catalog
/// entry states only `protocol` and `base_url`, which is all docs/providers.md requires (`error_map`
/// and `auth` are optional), and the keys come from `config.yaml` `providers.<name>.api_key {env}`.
/// The catalog is accepted as written. The deployment writes no `auth:` block, the open relay 1.5.5
/// ran, and it is a 1.5.5 document: the upgrade migrates it (writes `auth: { chain: [anonymous] }` and the
/// binding that keeps its reach) and says so in one BUSBAR-8014 line; `--validate` accepts it as boot
/// upgrades it. BUSBAR-8014 stays a refusal for a 1.6-authored config (decision D67).
#[cfg(all(unix, linked_section_pools))]
#[test]
fn the_published_benchmark_catalog_is_accepted_and_its_open_relay_refused() {
    let dir = fixture_dir("benchmark-busbar");
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/benchmark-busbar");
    let read =
        |name: &str| std::fs::read_to_string(fixture.join(name)).expect("benchmark template");
    std::fs::write(
        dir.join("config.yaml"),
        read("config.gen.yaml.tmpl").replace("{GW_PORT}", "0"),
    )
    .unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        read("providers.gen.yaml.tmpl").replace("{MOCK_PORT}", "9"),
    )
    .unwrap();
    let _ = common::boot::migrate(&dir.join("config.yaml"));
    let validated = Command::new(common::boot::exe())
        .arg("--validate")
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("BENCH_MOCK_KEY", "dummy")
        .env(
            "BENCH_BEDROCK_KEY",
            "AKIAMOCKACCESSKEY:mock-secret-access-key",
        )
        .output()
        .expect("validate the benchmark's deployment");
    let stdout = String::from_utf8_lossy(&validated.stdout);
    let stderr = String::from_utf8_lossy(&validated.stderr);
    assert_eq!(
        validated.status.code(),
        Some(0),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stderr.contains("schema /required") && !stderr.contains("error_map"),
        "the catalog is accepted as written: {stderr}"
    );
    assert!(
        stdout.contains("ok: config valid"),
        "the migrated benchmark config validates cleanly: stdout={stdout} stderr={stderr}"
    );
    let migrated = std::fs::read_to_string(dir.join("config.yaml")).expect("migrated config");
    assert!(
        migrated.contains("anonymous"),
        "the open relay was migrated to explicit anonymous chain:\n{migrated}"
    );
    assert!(
        !stderr.lines().any(|l| l.starts_with("  - ")),
        "no refusal line: {stderr}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Unstamped 1.5.5 configs are refused by `busbar --validate` with `BUSBAR-9007` naming
/// `busbar-migrate` (writing nothing to disk), and validate cleanly after `busbar-migrate`
/// upgrades them.
#[cfg(linked_section_pools)]
#[test]
fn validate_judges_an_unstamped_1_5_5_config_as_boot_migrates_it() {
    let dir = fixture_dir("validate-migrates-1-5-5");
    let golden =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/no_store_1_5_5.yaml");
    // The golden document plus the `auth:` a 1.5.5 deployment states (an omitted one is the open
    // relay boot refuses, BUSBAR-8014).
    let authored = std::fs::read_to_string(golden).expect("the 1.5.5 golden config")
        + "auth:\n  chain: [anonymous]\n";
    std::fs::write(dir.join("config.yaml"), &authored).unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n",
    )
    .unwrap();
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    let combined = format!("{stdout}{stderr}");
    assert_ne!(
        code, 0,
        "unstamped 1.5.5 config must be refused before busbar-migrate: {combined}"
    );
    assert!(
        combined.contains("BUSBAR-9007") && combined.contains("busbar-migrate"),
        "validate refusal must name BUSBAR-9007 and busbar-migrate: {combined}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("config.yaml")).unwrap(),
        authored,
        "--validate writes nothing"
    );
    assert!(
        !dir.join("config.yaml.1.5.5").exists(),
        "no backup is kept by --validate"
    );
    let _ = common::boot::migrate(&dir.join("config.yaml"));
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "a migrated 1.5.5 config validates: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("ok: config valid"), "{stdout}");
    let _ = std::fs::remove_dir_all(dir);
}

/// UD-66 (UD-22): `busbar-migrate` carries a 1.5.5 network listener's plaintext acceptance so the
/// migrated config passes `--validate` without refusing BUSBAR-3172.
#[cfg(linked_section_pools)]
#[test]
fn validate_judges_a_1_5_5_network_listener_with_the_acceptance_boot_writes() {
    let dir = fixture_dir("validate-migrates-1-5-5-listener");
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n",
    )
    .unwrap();
    let authored = "listen: \"0.0.0.0:0\"\nproviders:\n  mock:\n    api_key: { env: MOCK_KEY }\n\
                    models:\n  test-model:\n    provider: mock\nauth: { chain: [anonymous] }\n";
    std::fs::write(dir.join("config.yaml"), authored).unwrap();
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    let combined = format!("{stdout}{stderr}");
    assert_ne!(
        code, 0,
        "unstamped 1.5.5 network listener must be refused before busbar-migrate: {combined}"
    );
    assert!(
        combined.contains("BUSBAR-9007") && combined.contains("busbar-migrate"),
        "validate refusal must name BUSBAR-9007 and busbar-migrate: {combined}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("config.yaml")).unwrap(),
        authored,
        "--validate writes nothing"
    );
    assert!(
        !dir.join("config.yaml.1.5.5").exists(),
        "no backup is kept by --validate"
    );
    let report = common::boot::migrate(&dir.join("config.yaml"));
    assert!(
        report
            .iter()
            .any(|l| l.contains("listen_insecure_transport")),
        "the carried acceptance is said by busbar-migrate: {report:?}"
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "a migrated 1.5.5 network listener validates: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("ok: config valid"), "{stdout}");
    let _ = std::fs::remove_dir_all(dir);
}

use common::plugins;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-cli-validate-{}-{tag}-{}",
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
    std::fs::create_dir_all(d.join("plugins")).unwrap();
    d
}

fn store_unless_written(extra: &str) -> &'static str {
    if extra.lines().any(|l| l.starts_with("store:")) {
        ""
    } else {
        "store: {module: memory}\n"
    }
}

/// A deployment states its `auth:`: an omitted one is the open relay 1.5.5 ran, which boot (and so
/// `--validate`, which judges the document boot's upgrade plans) refuses (BUSBAR-8014). A fixture that
/// writes none serves callers that present no credential, explicitly.
fn auth_unless_written(extra: &str) -> &'static str {
    if extra.lines().any(|l| l.starts_with("auth:")) {
        ""
    } else {
        "auth: { chain: [anonymous] }\n"
    }
}

fn write_configs_1_5_5(dir: &Path, extra: &str) {
    std::fs::write(
        dir.join("providers.yaml"),
        r#"mock:
  protocol: anthropic
  base_url: "http://127.0.0.1:9"
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"listen: "127.0.0.1:0"
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
models:
  test-model:
    provider: mock
{}{}{extra}"#,
            store_unless_written(extra),
            auth_unless_written(extra)
        ),
    )
    .unwrap();
}

fn write_configs(dir: &Path, extra: &str) {
    std::fs::write(
        dir.join("providers.yaml"),
        r#"mock:
  protocol: anthropic
  base_url: "http://127.0.0.1:9"
"#,
    )
    .unwrap();
    let (models, extra_body) = if extra.contains("pools:\n") {
        (
            "",
            extra.replacen(
                "pools:\n",
                "pools:\n  models:\n    test-model:\n      provider: mock\n",
                1,
            ),
        )
    } else {
        (
            "pools:\n  models:\n    test-model:\n      provider: mock\n",
            extra.to_owned(),
        )
    };
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:0"
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
{models}{}{}{extra_body}"#,
            store_unless_written(extra),
            auth_unless_written(extra)
        ),
    )
    .unwrap();
}

#[cfg(linked_section_tools)]
fn write_tools_only_configs(dir: &Path, extra: &str) {
    std::fs::write(dir.join("providers.yaml"), "").unwrap();
    let catalog = if cfg!(linked_section_pools) {
        "providers: {}\n"
    } else {
        ""
    };
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "config_version: 1\nlisten: \"127.0.0.1:0\"\n{catalog}{}{}{extra}",
            store_unless_written(extra),
            auth_unless_written(extra)
        ),
    )
    .unwrap();
}

const UNSET_INTERPOLATION_VAR: &str = "BUSBAR_CLI_VALIDATE_TEST_UNSET_VAR";

fn command(dir: &Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .env_remove(UNSET_INTERPOLATION_VAR)
        .env("MOCK_KEY", "test-key-value")
        .env(
            "BUSBAR_SIGNING_KEY",
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS");
    command
}

fn run_busbar(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = command(dir).args(args).output().expect("run busbar");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// #287 (CRYPTO-SEAM §2.4, ENT-AUDIT-A8 §2.1 `crypto_identity_in_version`): `--version` names the
/// crypto backend and its module identity, byte for byte as the backend states them.
#[test]
fn version_names_the_crypto_backend_and_its_module() {
    let dir = fixture_dir("version-crypto");
    let (code, output, error) = run_busbar(&dir, &["--version"]);
    assert_eq!(code, 0, "{error}");
    let first = output.lines().next().unwrap_or_default();
    let identity = format!(
        " (crypto: {}; module: {})",
        busbar_crypto::BACKEND,
        busbar_crypto::module_version()
    );
    assert!(
        first.starts_with("busbar ") && first.ends_with(&identity),
        "{first:?} names the backend and its module: {identity:?}"
    );
    assert!(output.contains("\nbuild: profile="), "{output}");
    let _ = std::fs::remove_dir_all(dir);
}

/// docs/migration-1.6.md:174: "`--safe-mode` and the 1.6 interim `--ignore-overlay` are removed; each
/// returns a usage error naming `--config-only`." First on the line, it is refused before any
/// configuration is read.
#[test]
fn ignore_overlay_as_the_first_flag_is_a_usage_error_naming_config_only() {
    let dir = fixture_dir("ignore-first-missing");
    let (code, _, error) = run_busbar(&dir, &["--ignore-overlay"]);
    assert_eq!(code, 2, "a removed flag is a usage error: {error}");
    assert!(
        error.contains("'--ignore-overlay' is removed") && error.contains("--config-only"),
        "{error}"
    );
    assert!(
        !error.contains("config.yaml"),
        "refused before any configuration is read: {error}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// docs/migration-1.6.md:174 (and migration-1.6.md#155-deployments-that-used-a-configuration-overlay): a usage error naming `--config-only`,
/// wherever the flag stands.
#[test]
fn safe_mode_is_refused_as_usage_in_any_position() {
    let dir = fixture_dir("safe-mode-removed");
    for args in [
        vec!["--safe-mode"],
        vec!["--validate", "--safe-mode"],
        vec!["--config-only", "--safe-mode"],
    ] {
        let (code, _, error) = run_busbar(&dir, &args);
        assert_eq!(code, 2, "{args:?}: {error}");
        assert!(
            error.contains("'--safe-mode' is removed") && error.contains("--config-only"),
            "{args:?}: {error}"
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_missing_config_or_provider_flag_value_is_a_usage_error_before_boot() {
    let dir = fixture_dir("missing-flag-value");
    for args in [
        vec!["--config"],
        vec!["-c"],
        vec!["--providers"],
        vec!["--validate", "--config"],
        vec!["--config-only", "--providers"],
    ] {
        let (code, _, error) = run_busbar(&dir, &args);
        assert_eq!(code, 2, "{args:?}: {error}");
        assert!(
            error.contains("require explicit values"),
            "{args:?}: {error}"
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn commands_after_boot_options_exit_without_starting_the_gateway() {
    use std::process::Stdio;
    use std::time::Duration;

    let dir = fixture_dir("trailing-command");
    let config = dir.join("config.yaml");
    let providers = dir.join("providers.yaml");
    // A current document: 1.6 has no top-level `models:` (it is `pools.models`, the llm plane's).
    let catalog = if cfg!(linked_section_pools) {
        "providers: {}\n"
    } else {
        ""
    };
    std::fs::write(
        &config,
        format!(
            // Current documents: `--providers` is a 1.6 flag the one-time upgrade refuses.
            "config_version: 1\nlisten: '127.0.0.1:0'\nstore: {{module: memory}}\nauth:\n  chain: [anonymous]\n{catalog}"
        ),
    )
    .unwrap();
    std::fs::write(&providers, "").unwrap();
    // `--validate` honors `--config-only` exactly as boot does (docs/operations.md:165); the interim
    // `--ignore-overlay` is a usage error (docs/migration-1.6.md:174).
    for options in [
        vec!["-c".to_owned(), config.display().to_string()],
        vec!["--config-only".to_owned()],
        vec![
            "--providers".to_owned(),
            providers.display().to_string(),
            "--config-only".to_owned(),
        ],
        vec![
            format!("--config={}", config.display()),
            format!("--providers={}", providers.display()),
        ],
    ] {
        let mut child = command(&dir)
            .args(&options)
            .arg("--validate")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let result = common::lines::try_wait_bounded(&mut child, Duration::from_secs(10));
        let output = child.wait_with_output().unwrap();
        assert_eq!(
            result,
            Ok(0),
            "{options:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("ok: config valid"));
    }

    std::fs::remove_file(&config).unwrap();
    let missing = command(&dir)
        .current_dir(&dir)
        .args(["--config", "--version"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("require explicit values"));
    assert!(!String::from_utf8_lossy(&missing.stdout).starts_with("busbar "));
    let (code, output, error) = run_busbar(&dir, &["--config", "--version", "--version"]);
    assert_eq!(code, 2, "{error}");
    assert!(!output.starts_with("busbar "));

    let _ = std::fs::remove_dir_all(dir);
}

/// The real image `variable` names (an admissible MIN-3 cdylib built by CI; unset fails, never skips).
fn real_image(variable: &str) -> PathBuf {
    crate::common::needs_dropped_in_plugins(variable);
    let path = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is unset: it names the image under test (busbar-ci-checks test-libs); this test never skips")
    }));
    assert!(
        path.is_absolute() && path.is_file(),
        "{variable} names an existing absolute image: {}",
        path.display()
    );
    path
}

/// Drop the real image `variable` names into `dir/plugins` as an unsigned `kind` tarball, its manifest completed
/// from the image's stamp as `busbar pack` completes it. `manifest_abi`: the manifest declares that ABI instead of the
/// stamp's (a pack built for another host). Answers the manifest's alias (the module word a
/// config names).
/// The archive file name [`write_real_image`] drops for the image `variable` names.
fn image_archive(variable: &str) -> String {
    format!(
        "{}.tar.gz",
        plugins::native_image(&real_image(variable)).name
    )
}

fn write_real_image(dir: &Path, kind: &str, variable: &str, manifest_abi: Option<u32>) -> String {
    let library = real_image(variable);
    let bytes = std::fs::read(&library).expect("the image reads");
    let mut m = plugins::native_manifest(kind, &library, "acme");
    if let Some(abi) = manifest_abi {
        m.abi_version = abi;
    }
    let alias = m.alias.clone();
    std::fs::write(
        dir.join("plugins").join(format!("{}.tar.gz", m.name)),
        plugins::seal(m, &bytes),
    )
    .unwrap();
    alias
}

fn write_tarball(dir: &Path, file: &str, name: &str, alias: &str, lib: &[u8]) {
    let mut m = plugins::manifest("store", name, "acme");
    m.alias = alias.into();
    std::fs::write(dir.join("plugins").join(file), plugins::seal(m, lib)).unwrap();
}

/// [`plugins_block`] with the operator's base `plugins.fetch` pin of the archive `file` already dropped in `dir/plugins`:
/// a native Store bootstrap dependency loads only against its exact archive SHA-256.
fn pinned_plugins_block(dir: &Path, allow_untrusted: bool, file: &str) -> String {
    let archive = std::fs::read(dir.join("plugins").join(file)).expect("the dropped archive reads");
    format!(
        "{}  fetch:\n    - url: https://fixtures.example/{file}\n      sha256: \"{}\"\n",
        plugins_block(dir, true, allow_untrusted),
        plugins::sha256(&archive)
    )
}

fn plugins_block(dir: &Path, enabled: bool, allow_untrusted: bool) -> String {
    format!(
        "plugins:\n  enabled: {enabled}\n  dir: '{}'\n  trust:\n    allow_untrusted: {allow_untrusted}\n",
        dir.join("plugins").display()
    )
}

#[cfg(linked_section_pools)]
#[test]
fn validate_ok_on_valid_config_without_plugins() {
    let dir = fixture_dir("ok");
    write_configs(&dir, "");
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("ok: config valid"), "got {stdout}");
    assert!(stdout.contains("plugins:   disabled"), "got {stdout}");
    assert!(
        !stdout.contains("note:") && !stdout.contains("env var(s)"),
        "no config value here uses ${{VAR}} interpolation, so there must be no unset-env-var \
         note: got {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn print_metadata_blocklist_prints_builtin_plus_blocked() {
    let dir = fixture_dir("print-blocklist");
    write_configs(
        &dir,
        "security:\n  blocked_metadata_hosts: [\"internal-metadata.example\"]\n",
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--print-metadata-blocklist"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    // The command names no parse error (it may hold a secret); `--validate` says why a read failed.
    let stderr = if stderr.contains("did not parse") {
        let (_, validated, refused) = run_busbar(&dir, &["--validate"]);
        format!("{stderr} --validate: {validated} {refused}")
    } else {
        stderr
    };
    let printed: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        printed,
        vec![
            "169.254.0.0/16",
            "\x3100.100.100.200",
            "168.63.129.16",
            "192.0.0.192",
            "fd00:ec2::254",
            "metadata",
            "metadata.goog",
            "metadata.google.internal",
            "metadata.internal",
            "metadata.azure.com",
            "metadata.azure.internal",
            "metadata.tencentyun.com",
            "metadata.platformequinix.com",
            "metadata.packet.net",
            "instance-data",
            "instance-data.ec2.internal",
            "fd00:ec2::23",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "fd00:42::42",
            "fe80::/10",
            "internal-metadata.example",
        ],
        "1.5.5's eleven lines in their order, the enforced entries it never listed, then the \
         operator's additions; stderr={stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// WP3 hook step: a pool's ranking strategy is a declared word (D_WORD) of an admitted native hook image; config
/// validation reads it from the native images, never from a hook door. A pool names its strategy in its
/// `hooks:` list (docs/configuration.md:940 and :1584 `hooks: [cheapest]`; `policy:` was never a pool key,
/// 1.5.5 included).
#[cfg(linked_section_pools)]
#[test]
fn validate_accepts_a_pool_ranked_by_a_native_hook_images_declared_word() {
    let dir = fixture_dir("pools-native-ranking");
    write_configs(
        &dir,
        "pools:\n  ranked:\n    hooks: [cheapest]\n    members: [{model: test-model}]\n",
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("ok: config valid — 1 provider(s), 1 member(s), 1 member group(s)"),
        "got {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_accepts_root_pools_named_after_a_reserved_sub_key_as_1_5_5_did() {
    let dir = fixture_dir("pools-named-tier-work");
    write_configs(
        &dir,
        "pools:\n  tier:\n    members: [{model: test-model, tier: large}]\n  work:\n    \
         members: [{model: test-model}]\n",
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("ok: config valid — 1 provider(s), 1 member(s), 2 member group(s)"),
        "got {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// One `context_max` per model across pools (BUSBAR-busbar-plane-models-3102) is the llm plane's check over its own block
/// (plane-llm `pools_block::the_plane_refuses_what_core_refused`); core's group grammar no longer
/// states it (E08). `--validate` runs the plane's check, so the operator still gets the refusal, and an
/// identical or an absent window is no conflict (NEEDS 925: no plane-llm case holds those two).
#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_conflicting_context_max_through_the_plane() {
    let run = |tag: &str, a: &str, b: &str| {
        let dir = fixture_dir(tag);
        write_configs(
            &dir,
            &format!(
                "pools:\n  pool-a:\n    members: [{{model: test-model{a}}}]\n  pool-b:\n    \
                 members: [{{model: test-model{b}}}]\n"
            ),
        );
        let out = run_busbar(&dir, &["--validate"]);
        let _ = std::fs::remove_dir_all(&dir);
        out
    };
    let (code, stdout, stderr) = run(
        "context-max-conflict",
        ", context_max: 128000",
        ", context_max: 200000",
    );
    assert_eq!(code, 1, "stdout={stdout} stderr={stderr}");
    assert!(
        stderr.contains("model 'test-model' has conflicting context_max across pools"),
        "the plane's refusal names the model: {stderr}"
    );
    for (tag, a, b) in [
        (
            "context-max-identical",
            ", context_max: 128000",
            ", context_max: 128000",
        ),
        ("context-max-absent", ", context_max: 128000", ""),
    ] {
        let (code, stdout, stderr) = run(tag, a, b);
        assert_eq!(code, 0, "{tag}: stdout={stdout} stderr={stderr}");
        assert!(
            !stderr.contains("conflicting context_max"),
            "{tag}: {stderr}"
        );
    }
}

#[cfg(linked_section_pools)]
#[test]
fn validate_notes_unset_interpolated_env_vars_by_name() {
    let dir = fixture_dir("unsetenv");

    write_configs(
        &dir,
        &format!("# smoke-tests unset-env-var interpolation: ${{{UNSET_INTERPOLATION_VAR}}}\n"),
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "an unset interpolation var is a note, not a failure: {stderr}"
    );
    assert!(
        stdout.contains("1 env var(s) referenced but unset here")
            && stdout.contains(UNSET_INTERPOLATION_VAR),
        "expected the unset-var note naming the variable, got: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_fails_on_unknown_config_key() {
    let dir = fixture_dir("badkey");
    write_configs(&dir, "goovernance:\n  admin_token: x\n");
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("goovernance"),
        "names the bad key: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_fails_when_store_plugin_referenced_but_plugins_disabled() {
    let dir = fixture_dir("disabled");
    write_configs(&dir, "store:\n  module: acme-kv\n");
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("plugins.enabled"),
        "names the flag: {stderr}"
    );
    assert!(stderr.contains("acme-kv"), "names the store: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_fails_on_unresolvable_auth_chain_plugin() {
    let dir = fixture_dir("authplugin");
    write_configs(
        &dir,
        &format!(
            // 1.5.3: the provider is DEFINED once and referenced by bare name.
            "identity-providers:\n  oidc:\n    module: oidc\n    settings: {{}}\n\
             auth:\n  chain: [oidc]\n{}",
            plugins_block(&dir, true, true)
        ),
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 1,
        "an auth.chain module with no matching installed plugin must fail --validate: {stderr}"
    );
    assert!(
        stderr.contains("no plugin matching") || stderr.contains("was not loaded"),
        "expected the registry-aware unresolved-plugin error (not the old blanket \
         pre-registry rejection), got: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_fails_on_invalid_tarball_in_enabled_dir() {
    let dir = fixture_dir("invalid");
    std::fs::write(dir.join("plugins/junk.tar.gz"), b"not a tarball").unwrap();
    write_configs(&dir, &plugins_block(&dir, true, false));
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("junk.tar.gz"), "names the file: {stderr}");
    assert!(stderr.contains("plugin validation failed"), "got {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_fails_on_sha_mismatch() {
    let dir = fixture_dir("sha");
    let mut m = plugins::manifest("store", "acme-store-x", "acme");
    m.alias = "x".into();
    m.sha256 = plugins::sha256(b"OTHER bytes");
    let bytes = plugins::package(&m, b"real bytes");
    std::fs::write(dir.join("plugins/x.tar.gz"), bytes).unwrap();
    write_configs(&dir, &plugins_block(&dir, true, false));
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("integrity"),
        "names the sha mismatch: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_trust_gate_matches_boot() {
    let dir = fixture_dir("trust");
    let alias = write_real_image(&dir, "store", "BUSBAR_TEST_SQLITE_CDYLIB", None);
    write_configs(
        &dir,
        &format!(
            "{}store:\n  module: {alias}\n",
            pinned_plugins_block(&dir, false, &image_archive("BUSBAR_TEST_SQLITE_CDYLIB"))
        ),
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("allow_untrusted"),
        "names the opt-in: {stderr}"
    );

    write_configs(
        &dir,
        &format!(
            "{}store:\n  module: {alias}\n",
            pinned_plugins_block(&dir, true, &image_archive("BUSBAR_TEST_SQLITE_CDYLIB"))
        ),
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(stdout.contains("1 validated"), "got {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_summary_names_an_unsigned_tarball_as_the_signing_gate_reads_it() {
    let dir = fixture_dir("gate-lines");
    write_tarball(
        &dir,
        "p.tar.gz",
        "busbar-store-docstore",
        "docstore",
        b"lib",
    );
    write_configs(&dir, &plugins_block(&dir, true, false));
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "the linked store answers the config: stderr={stderr}"
    );
    assert!(
        stdout.contains("0 validated, 1 skipped"),
        "the summary's count, as the gate matches it: {stdout}"
    );
    let line = stdout
        .lines()
        .find(|l| {
            l.trim_start()
                .starts_with("skipped: busbar-store-docstore (p.tar.gz) ")
        })
        .unwrap_or_else(|| panic!("the skip line names the manifest and the file: {stdout}"));
    assert!(
        line.contains("manifest carries no signature"),
        "the skip line names the trust reason the gate matches: {line}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_fails_on_alias_conflict_naming_both() {
    let dir = fixture_dir("conflict");
    write_tarball(&dir, "a.tar.gz", "busbar-store-kv-plugin", "kv", b"a");
    write_tarball(&dir, "b.tar.gz", "acme-store-kv", "kv", b"b");
    write_configs(&dir, &plugins_block(&dir, true, true));
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("busbar-store-kv-plugin") && stderr.contains("acme-store-kv"),
        "names both: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn list_plugins_reports_statuses_without_loading() {
    let dir = fixture_dir("list");
    write_tarball(
        &dir,
        "good.tar.gz",
        "busbar-store-docstore",
        "docstore",
        b"g",
    );
    write_tarball(&dir, "third.tar.gz", "acme-store-dynamo", "dynamo", b"t");
    std::fs::write(dir.join("plugins/junk.tar.gz"), b"garbage").unwrap();

    write_configs(
        &dir,
        &format!(
            "{}store:\n  module: docstore\n",
            plugins_block(&dir, true, true)
        ),
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--list-plugins"]);
    assert_eq!(
        code, 0,
        "list-plugins is informational: {stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("LOADS (store.module: docstore)"),
        "the selected store row: {stdout}"
    );
    assert!(stdout.contains("busbar-store-docstore"), "{stdout}");
    assert!(stdout.contains("acme-store-dynamo"), "{stdout}");
    assert!(stdout.contains("ready"), "{stdout}");
    assert!(stdout.contains("INVALID"), "the junk row: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// UD-66: old settings are migrated, never refused. `--list-plugins` inventories an unstamped 1.5.5
/// config.yaml as boot runs it, the document boot's migration plans in memory: 1.5.5's
/// `plugins.trust.allow_unsigned` / `allow_third_party` (both true) is `allow_untrusted: true` there,
/// so the unsigned store archive the config selects is ready and LOADS. Nothing is written: no stamp,
/// no backup.
#[test]
fn list_plugins_inventories_an_unstamped_1_5_5_config_as_boot_migrates_it() {
    let dir = fixture_dir("list-migrates-1-5-5");
    write_tarball(
        &dir,
        "docstore.tar.gz",
        "busbar-store-docstore",
        "docstore",
        b"d",
    );
    write_configs_1_5_5(
        &dir,
        &format!(
            "plugins:\n  enabled: true\n  dir: '{}'\n  trust:\n    allow_unsigned: true\n    \
             allow_third_party: true\nstore:\n  module: docstore\n",
            dir.join("plugins").display()
        ),
    );
    let _ = common::boot::migrate(&dir.join("config.yaml"));
    let migrated = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
    let (code, stdout, stderr) = run_busbar(&dir, &["--list-plugins"]);
    assert_eq!(
        code, 0,
        "a migrated 1.5.5 config is inventoried: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("LOADS (store.module: docstore)"),
        "the selected store row, under the migrated trust policy: {stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("config.yaml")).unwrap(),
        migrated,
        "--list-plugins writes nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--list-plugins`'s "selected" row is `plugins.enabled && row.status == "ready" && (name ==
/// store_ref || alias == store_ref)` — every conjunct actually gates selection, not just the
/// alias-match branch the sibling test above happens to exercise (there, alias == store_ref but
/// name never equals it, so a name==store_ref mutant would slip through unnoticed). This test
/// isolates each remaining conjunct:
///   1. NAME-only match (alias deliberately different from store_ref) still selects.
///   2. An UNTRUSTED row whose name matches store_ref does NOT select (status != "ready").
///   3. `plugins.enabled: false` suppresses selection even when name/status both match, and
///      reports the "inert" status instead of "LOADS".
#[test]
fn list_plugins_selected_row_requires_every_conjunct() {
    let dir = fixture_dir("list-name-match");
    write_tarball(
        &dir,
        "byname.tar.gz",
        "docstore",
        "totally-different-alias",
        b"n",
    );
    write_configs(
        &dir,
        &format!(
            "{}store:\n  module: docstore\n",
            plugins_block(&dir, true, true)
        ),
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--list-plugins"]);
    assert_eq!(code, 0, "{stdout} stderr={stderr}");
    assert!(
        stdout.contains("LOADS (store.module: docstore)"),
        "a NAME match alone (alias differs) must still select: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    let dir = fixture_dir("list-untrusted-match");
    write_tarball(&dir, "untrusted.tar.gz", "docstore", "docstore", b"u");
    write_configs(
        &dir,
        &format!(
            "{}store:\n  module: docstore\n",
            plugins_block(&dir, true, false)
        ),
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--list-plugins"]);
    assert_eq!(code, 0, "{stdout} stderr={stderr}");
    assert!(
        !stdout.contains("LOADS"),
        "a name/alias match with a non-\"ready\" status must NOT select: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    let dir = fixture_dir("list-disabled-match");
    write_tarball(&dir, "disabled.tar.gz", "docstore", "docstore", b"d");
    write_configs(
        &dir,
        &format!(
            "{}store:\n  module: docstore\n",
            plugins_block(&dir, false, true)
        ),
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--list-plugins"]);
    assert_eq!(code, 0, "{stdout} stderr={stderr}");
    assert!(
        !stdout.contains("LOADS"),
        "plugins.enabled: false must suppress selection even on an otherwise-matching row: {stdout}"
    );
    assert!(
        stdout.contains("inert: plugins.enabled is false"),
        "got {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_fails_when_a_plugin_is_referenced_but_plugins_are_disabled() {
    let dir = fixture_dir("gate-store");
    write_configs(&dir, "store:\n  module: docstore\n");
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("store.module: 'docstore' requires the plugin subsystem")
            && stderr.contains("plugins.enabled is false"),
        "got {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    let dir = fixture_dir("gate-auth");
    write_configs(
        &dir,
        "identity-providers:\n  oidc: { module: oidc }\nauth:\n  chain: [oidc]\n",
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("auth.chain names plugin module(s)") && stderr.contains("[oidc]"),
        "got {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    let dir = fixture_dir("gate-hook");
    write_configs(
        &dir,
        "hooks:\n  audit:\n    kind: tap\n    module: webrequest\n    prompt: ro\n",
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("the hooks registry names plugin module(s)")
            && stderr.contains("[webrequest]"),
        "got {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_fails_when_store_module_resolves_to_a_non_store_plugin_kind() {
    let dir = fixture_dir("wrongkind");
    let alias = write_real_image(&dir, "hook", "BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB", None);
    write_configs(
        &dir,
        &format!(
            "{}store:\n  module: {alias}\n",
            pinned_plugins_block(
                &dir,
                true,
                &image_archive("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB")
            )
        ),
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1, "a kind mismatch must fail --validate: {stderr}");
    assert!(
        stderr.contains("not a store plugin"),
        "must name the specific kind-mismatch reason, not a generic failure: {stderr}"
    );
    assert!(
        stderr.contains("kind 'hook'"),
        "must name the actual (wrong) kind resolved: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_fails_when_keys_chain_lacks_signing_key() {
    let dir = fixture_dir("sk-missing");
    write_configs(&dir, "auth:\n  chain:\n    - keys\n");
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 1,
        "a `keys` chain with no signing key must fail --validate: {stderr}"
    );
    assert!(
        stderr.contains("auth.signing_key is required")
            && stderr.contains("--generate-signing-key"),
        "the error must be actionable (name the key + the generate command): {stderr}"
    );

    assert!(
        !dir.join("busbar-signing.key").exists(),
        "busbar must NOT write a signing key (the boot-loop bug being fixed)"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_ok_when_keys_chain_has_signing_key_and_writes_no_file() {
    let dir = fixture_dir("sk-ok");
    write_configs(
        &dir,
        "auth:\n  chain:\n    - keys\n  signing_key: { env: BUSBAR_SIGNING_KEY }\nidentity-providers:\n  admin-tokens: { module: admin-tokens, settings: { sha256: \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\" } }\n",
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "a `keys` chain WITH a signing_key ref (and an admin mint path) validates clean: {stderr}"
    );
    assert!(stdout.contains("ok: config valid"), "got {stdout}");
    assert!(
        !dir.join("busbar-signing.key").exists(),
        "--validate must never generate/persist a signing key"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn generate_signing_key_emits_a_usable_referenced_key() {
    let dir = fixture_dir("sk-gen");
    let out = Command::new(common::boot::exe())
        .args(["--generate-signing-key"])
        .output()
        .expect("run busbar --generate-signing-key");
    assert_eq!(out.status.code(), Some(0));
    let hex = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(hex.len(), 64, "the key is 64 hex chars on stdout: {hex:?}");
    assert!(
        hex.chars().all(|c| c.is_ascii_hexdigit()),
        "the key is hex only: {hex}"
    );

    let keyfile = dir.join("signing.key");
    std::fs::write(&keyfile, &hex).unwrap();
    write_configs(
        &dir,
        &format!(
            "auth:\n  chain:\n    - keys\n  signing_key: {{ file: '{}' }}\nidentity-providers:\n  admin-tokens: {{ module: admin-tokens, settings: {{ sha256: \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\" }} }}\n",
            keyfile.display()
        ),
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "a generated key, written to a file and referenced, must validate: {stderr}"
    );
    assert!(stdout.contains("ok: config valid"), "got {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
fn write_legacy_overlay_selector(dir: &Path, overlay: &Path) {
    let config_path = dir.join("config.yaml");
    let mut config = std::fs::read_to_string(&config_path).expect("read fixture config.yaml");

    if !config.contains("\nconfig:\n") {
        config.push_str(&format!(
            "\nconfig:\n  overlay:\n    file: '{}'\n",
            overlay.display()
        ));
        std::fs::write(&config_path, config)
            .expect("rewrite fixture config.yaml with overlay pointer");
    }
}

#[cfg(linked_section_pools)]
fn overlay_validation_tree(dir: &Path) -> std::collections::BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(
        root: &Path,
        dir: &Path,
        tree: &mut std::collections::BTreeMap<PathBuf, Option<Vec<u8>>>,
    ) {
        for entry in std::fs::read_dir(dir).expect("read the CLI fixture tree") {
            let path = entry.unwrap().path();
            let key = path.strip_prefix(root).unwrap().to_path_buf();
            if path.is_dir() {
                tree.insert(key, None);
                walk(root, &path, tree);
            } else {
                tree.insert(key, Some(std::fs::read(path).unwrap()));
            }
        }
    }
    let mut tree = std::collections::BTreeMap::new();
    walk(dir, dir, &mut tree);
    tree
}

#[cfg(linked_section_pools)]
#[test]
/// docs/migration-1.6.md#155-deployments-that-used-a-configuration-overlay "Selection and folding": the upgrade selects `config.overlay.file`
/// and folds it with its old semantics. The standalone migrator refuses a pending fold with
/// `--config-only`. After migration, `--validate` checks the folded value without writing a file.
fn validate_judges_a_selected_1_5_5_overlay_folded_without_file_effects() {
    let dir = fixture_dir("rootovl");
    write_configs_1_5_5(&dir, "");
    let overlay = dir.join("overlay.json");
    std::fs::write(
        &overlay,
        r#"{"version":1,"root":{"limits":{"reasoning_effort_budgets":{"minimal":16384,"low":8192,"medium":4096,"high":1024}}}}"#,
    )
    .unwrap();
    write_legacy_overlay_selector(&dir, &overlay);
    let cfg_only = common::boot::run_migrator(&dir.join("config.yaml"), &["--config-only"], &[])
        .expect_err("config-only migration refuses a selected overlay");
    assert!(
        cfg_only.contains("overlay"),
        "config-only refusal names overlay: {cfg_only}"
    );
    let _ = common::boot::migrate(&dir.join("config.yaml"));
    for args in [vec!["--validate"], vec!["--validate", "--config-only"]] {
        let before = overlay_validation_tree(&dir);
        let (code, _, stderr) = run_busbar(&dir, &args);
        assert_eq!(
            code, 1,
            "{args:?}: the folded overlay's invalid setting is refused: {stderr}"
        );
        assert!(
            stderr.contains("reasoning_effort_budgets")
                && stderr.contains("ascending")
                && !stderr.contains("--migrate-config")
                && !stderr.contains("--migrate-overlay"),
            "{args:?}: {stderr}"
        );
        assert_eq!(
            overlay_validation_tree(&dir),
            before,
            "native validation must not import, quarantine, or rewrite files"
        );
    }
    write_configs(
        &dir,
        "limits:\n  reasoning_effort_budgets: {minimal: 16384, low: 8192, medium: 4096, high: 1024}\n",
    );
    for args in [vec!["--validate"], vec!["--validate", "--config-only"]] {
        let before = overlay_validation_tree(&dir);
        let (code, _, stderr) = run_busbar(&dir, &args);
        assert_eq!(
            code, 1,
            "an invalid current root config still fails: {stderr}"
        );
        assert!(
            stderr.contains("reasoning_effort_budgets") && stderr.contains("ascending"),
            "{stderr}"
        );
        assert_eq!(overlay_validation_tree(&dir), before);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
/// docs/migration-1.6.md#155-deployments-that-used-a-configuration-overlay "Selection and folding": a well-formed overlay the selector names is
/// folded by busbar-migrate and the folded configuration validates; the report names the selected file, and
/// `--validate` writes nothing.
fn validate_folds_a_well_formed_selected_1_5_5_overlay_in_memory() {
    let dir = fixture_dir("rootovlok");
    write_configs_1_5_5(&dir, "");
    let overlay = dir.join("overlay.json");
    std::fs::write(
        &overlay,
        r#"{"version":1,"root":{"per_request_fee":9,"limits":{"max_inbound_concurrent":256}}}"#,
    )
    .unwrap();
    write_legacy_overlay_selector(&dir, &overlay);
    let report = common::boot::migrate(&dir.join("config.yaml"));
    let before = overlay_validation_tree(&dir);
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "the folded overlay validates: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("ok: config valid")
            && report
                .iter()
                .any(|line| line.contains(&format!("overlay: `{}`", overlay.display())))
            && !stderr.contains("--migrate-config")
            && !stderr.contains("--migrate-overlay"),
        "the migration report names the selected overlay: {report:?} {stdout} {stderr}"
    );
    assert_eq!(overlay_validation_tree(&dir), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
/// docs/migration-1.6.md#155-deployments-that-used-a-configuration-overlay "Selection and folding": with no `config.overlay` selector, a
/// nonempty `BUSBAR_CONFIG_OVERLAY` selects the 1.5.5 overlay for busbar-migrate, which folds it: `--validate`
/// judges the folded value (an invalid one refused by its rule, a valid one over an invalid root
/// accepted, as 1.5.5's effective configuration was) and writes nothing.
fn validate_folds_the_overlay_the_retired_environment_selector_names() {
    static OVL_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let migrate_with_ovl = |config: &Path, overlay: &Path| {
        let _guard = OVL_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let prior = std::env::var_os("BUSBAR_CONFIG_OVERLAY");
        std::env::set_var("BUSBAR_CONFIG_OVERLAY", overlay);
        let _ = common::boot::migrate(config);
        match prior {
            Some(prev) => std::env::set_var("BUSBAR_CONFIG_OVERLAY", prev),
            None => std::env::remove_var("BUSBAR_CONFIG_OVERLAY"),
        }
    };
    let dir = fixture_dir("ovlenvdep");
    write_configs_1_5_5(&dir, "");
    let overlay = dir.join("bad-overlay.json");
    std::fs::write(
        &overlay,
        r#"{"version":1,"root":{"limits":{"reasoning_effort_budgets":{"minimal":16384,"low":8192,"medium":4096,"high":1024}}}}"#,
    )
    .unwrap();
    migrate_with_ovl(&dir.join("config.yaml"), &overlay);
    let before = overlay_validation_tree(&dir);
    let out = command(&dir)
        .current_dir(&dir)
        .arg("--validate")
        .output()
        .expect("run the native validator");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "the environment-selected overlay is folded and its invalid setting refused: {stderr}"
    );
    assert!(
        stderr.contains("reasoning_effort_budgets") && stderr.contains("ascending"),
        "{stderr}"
    );
    assert_eq!(
        overlay_validation_tree(&dir),
        before,
        "validation must not import, rewrite, or quarantine files"
    );

    let dir2 = fixture_dir("ovlenvdep-good");
    let overlay2 = dir2.join("good-overlay.json");
    std::fs::write(&overlay2, r#"{"version":1,"root":{"limits":{"reasoning_effort_budgets":{"minimal":1024,"low":4096,"medium":8192,"high":16384}}}}"#).unwrap();
    write_configs_1_5_5(
        &dir2,
        "limits:\n  reasoning_effort_budgets: {minimal: 16384, low: 8192, medium: 4096, high: 1024}\n",
    );
    migrate_with_ovl(&dir2.join("config.yaml"), &overlay2);
    let before = overlay_validation_tree(&dir2);
    let out = command(&dir2)
        .current_dir(&dir2)
        .arg("--validate")
        .output()
        .expect("run the folded-overlay native validator");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the folded overlay's valid setting replaces the root's, as 1.5.5 ran it: {stderr}"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok: config valid"));
    assert_eq!(
        overlay_validation_tree(&dir2),
        before,
        "folded-overlay validation has no file effects"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[cfg(linked_operator_auth)]
#[test]
fn validate_fails_on_unresolvable_browser_login_client_secret() {
    const UNSET_VAR: &str = "BUSBAR_TEST_B1_OIDC_CLIENT_SECRET_NEVER_SET";
    // The 1.6 operator credential (docs/migration-1.6.md#operator-credential): the SHA-256 of
    // "test-admin-token", so the refusal under test is the browser_login secret alone.
    const OPERATOR_DIGEST: &str =
        "17d6bfe05d1b1fb7bc499f8e3f639c7b3eda4c40f321eef8887a0c04c89a99c5";
    let dir = fixture_dir("b1-browser-login-secret");
    write_configs(
        &dir,
        &format!(
            "public_url: \"https://busbar.example.com\"\n\
             identity-providers:\n\
             \x20 admin-tokens:\n\
             \x20   module: admin-tokens\n\
             \x20   settings: {{ sha256: \"{OPERATOR_DIGEST}\" }}\n\
             \x20   browser_login:\n\
             \x20     client_secret: {{ env: {UNSET_VAR} }}\n\
             auth:\n\
             \x20 chain: [anonymous]\n\
             \x20 admin_auth:\n\
             \x20   - admin-tokens\n"
        ),
    );
    let out = Command::new(common::boot::exe())
        .arg("--validate")
        .env_remove(UNSET_VAR)
        .env("MOCK_KEY", "test-key-value")
        .env("BUSBAR_ADMIN_TOKEN", "test-admin-token")
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .output()
        .expect("run busbar");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        code, 1,
        "a client_secret under browser_login must FAIL --validate, never be silently skipped \
         (KR-I9: it is the auth instance's settings secret, not a core key): \
         stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stdout.contains("ok: config valid"),
        "--validate must not report the config valid: {stdout}"
    );
    assert!(
        stderr.contains("client_secret"),
        "the error must NAME the key so it is actionable: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_tools)]
#[test]
fn validate_refuses_a_publish_as_collision_with_a_namespaced_default() {
    let dir = fixture_dir("publish-as-collision");
    write_tools_only_configs(
        &dir,
        r#"tools:
  format: 2
  servers:
    foo:
      url: "https://foo.internal/rpc"
      pin: { mechanism: unpinned }
      tools_allow: { bar: {} }
    other:
      url: "https://other.internal/rpc"
      pin: { mechanism: unpinned }
      tools_allow:
        anything:
          publish_as: foo_bar
"#,
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    let all = format!("{stdout}{stderr}");
    assert_eq!(code, 1, "a colliding config must not validate clean: {all}");
    assert!(all.contains("published as `foo_bar`"), "{all}");

    assert!(all.contains("tools.foo.tools_allow.bar"), "{all}");
    assert!(
        all.contains("tools.other.tools_allow.anything.publish_as"),
        "{all}"
    );

    write_tools_only_configs(
        &dir,
        r#"tools:
  format: 2
  servers:
    foo:
      url: "https://foo.internal/rpc"
      pin: { mechanism: unpinned }
      tools_allow: { bar: {} }
    other:
      url: "https://other.internal/rpc"
      pin: { mechanism: unpinned }
      tools_allow:
        anything:
          publish_as: greet
"#,
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "distinct published names must validate clean: {stdout}{stderr}"
    );
}

#[cfg(linked_section_pools)]
#[test]
fn the_operator_visible_protocol_order_is_exactly_the_shipped_one() {
    let d = fixture_dir("protocol-order");
    write_configs(&d, "");

    std::fs::write(
        d.join("providers.yaml"),
        r#"mock:
  protocol: definitely-not-a-protocol
  base_url: "http://127.0.0.1:9"
"#,
    )
    .unwrap();
    let (code, out, err) = run_busbar(&d, &["--validate"]);
    let all = format!("{out}{err}");
    assert_ne!(code, 0, "an unknown protocol must fail validation: {all}");
    // 1.6 keeps no protocol list of core's own: the line names the words the loaded planes declare, in
    // the one stable order docs/errors/1.6/BUSBAR-3126.md shows ("must be one of: anthropic, bedrock,
    // cohere, gemini, openai, responses"), whatever order the planes were admitted in.
    let listed = all
        .split("provider 'mock' has unknown protocol 'definitely-not-a-protocol': must be one of: ")
        .nth(1)
        .and_then(|rest| rest.split(". ").next())
        .unwrap_or_else(|| panic!("BUSBAR-3126's line names the supported words: {all}"));
    let words: Vec<&str> = listed.split(',').map(str::trim).collect();
    let mut sorted = words.clone();
    sorted.sort();
    assert_eq!(
        words, sorted,
        "the operator-visible order is the documented one: {all}"
    );
    for word in [
        "anthropic",
        "bedrock",
        "cohere",
        "gemini",
        "openai",
        "responses",
    ] {
        assert!(words.contains(&word), "`{word}` is named: {all}");
    }
}

#[cfg(linked_section_pools)]
fn run_cli(
    config_env: Option<&Path>,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (i32, String, String) {
    let mut c = Command::new(common::boot::exe());
    c.args(args).env("MOCK_KEY", "test-key-value").env(
        "BUSBAR_SIGNING_KEY",
        "0000000000000000000000000000000000000000000000000000000000000001",
    );
    match config_env {
        Some(p) => {
            c.env("BUSBAR_CONFIG", p);
        }
        None => {
            c.env_remove("BUSBAR_CONFIG");
        }
    }
    for (k, v) in extra_env {
        c.env(k, v);
    }
    let out = c.output().expect("run busbar");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[cfg(linked_section_pools)]
#[test]
fn config_flag_overrides_env_and_default() {
    let dir = fixture_dir("cfgflag");

    let real = dir.join("real");
    std::fs::create_dir_all(real.join("plugins")).unwrap();
    write_configs(&real, "");
    let real_config = real.join("config.yaml");
    let bogus = dir.join("bogus").join("config.yaml");

    let (code, stdout, stderr) = run_cli(
        Some(&bogus),
        &["--validate", "-c", real_config.to_str().unwrap()],
        &[],
    );
    assert_eq!(
        code, 0,
        "-c/--config must override a (bogus) BUSBAR_CONFIG and the default: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("ok: config valid"), "got {stdout}");
    assert!(
        stdout.contains(real_config.to_str().unwrap()),
        "the validate output must name the FLAG's config path, proving it won over BUSBAR_CONFIG: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn providers_flag_overrides_providers_file_and_default() {
    let dir = fixture_dir("provflag");

    let cfgdir = dir.join("cfg");
    std::fs::create_dir_all(&cfgdir).unwrap();
    let config = cfgdir.join("config.yaml");
    std::fs::write(
        &config,
        // `--providers` is a 1.6 flag: the document is current (`config_version: 1`); a 1.5.5 one is
        // upgraded from the catalog 1.5.5 read and refuses the flag (busbar-migrate PROVIDERS_TEXT).
        "config_version: 1\n\
         listen: \"127.0.0.1:0\"\n\
         auth: { chain: [anonymous] }\n\
         store: {module: memory}\n\
         providers:\n\
         \x20 mock:\n\
         \x20   api_key: { env: MOCK_KEY }\n\
         pools:\n\
         \x20 insecure_transport: { accept: plaintext, reason: \"loopback test mock\" }\n\
         \x20 models:\n\
         \x20   test-model:\n\
         \x20     provider: mock\n\
         providers_file: does-not-exist.yaml\n",
    )
    .unwrap();

    let real_catalog = dir.join("real-providers.yaml");
    std::fs::write(
        &real_catalog,
        "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n",
    )
    .unwrap();

    let (code, _stdout, stderr) = run_cli(Some(&config), &["--validate"], &[]);
    assert_eq!(
        code, 1,
        "a providers_file pointing at a missing catalog must fail --validate: {stderr}"
    );

    let (code, stdout, stderr) = run_cli(
        Some(&config),
        &["--validate", "--providers", real_catalog.to_str().unwrap()],
        &[],
    );
    assert_eq!(
        code, 0,
        "--providers must override providers_file: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("ok: config valid"), "got {stdout}");
    assert!(
        stdout.contains(real_catalog.to_str().unwrap()),
        "the validate output must name the FLAG's catalog, proving it won over providers_file: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// docs/migration-1.6.md:192-199 and docs/configuration.md:89-91: a 1.5.5 launcher still starts;
/// `BUSBAR_PROVIDERS` is said once (BUSBAR-3029, never echoing its value) and "read as the catalog
/// path, as 1.5.5 did, unless `--providers` names one".
#[cfg(linked_section_pools)]
#[test]
fn retired_busbar_providers_env_is_read_as_the_catalog_path_as_1_5_5_read_it() {
    let dir = fixture_dir("provenvdep");
    write_configs(&dir, "");
    let config = dir.join("config.yaml");
    let said_once = |stderr: &str| {
        stderr
            .lines()
            .filter(|line| {
                line.contains(&retired_notice("BUSBAR_PROVIDERS"))
                    && line.contains("providers_file")
            })
            .count()
            == 1
    };

    // The variable selects the catalog: a path that does not exist is the catalog that fails to read.
    let bogus = dir.join("bogus-providers.yaml");
    let (code, stdout, stderr) = run_cli(
        Some(&config),
        &["--validate"],
        &[("BUSBAR_PROVIDERS", bogus.to_str().unwrap())],
    );
    assert_eq!(code, 1, "the selected catalog does not exist: {stderr}");
    assert!(!stdout.contains("ok: config valid"), "{stdout}");
    assert!(
        stderr.contains(bogus.to_str().unwrap()),
        "the read names the catalog the variable selected: {stderr}"
    );
    assert!(said_once(&stderr), "one BUSBAR-3029 line: {stderr}");
    assert!(
        stderr
            .lines()
            .filter(|line| line.contains(&retired_notice("BUSBAR_PROVIDERS")))
            .all(|line| !line.contains(bogus.to_str().unwrap())),
        "the notice never echoes the value: {stderr}"
    );

    // A real catalog through the variable validates, and the notice is still said.
    let catalog = dir.join("providers.yaml");
    let (code, stdout, stderr) = run_cli(
        Some(&config),
        &["--validate"],
        &[("BUSBAR_PROVIDERS", catalog.to_str().unwrap())],
    );
    assert_eq!(code, 0, "the launcher still starts: {stdout}{stderr}");
    assert!(stdout.contains("ok: config valid"), "{stdout}");
    assert!(said_once(&stderr), "one BUSBAR-3029 line: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The leading text of the BUSBAR-3029 line for one retired launch variable. The code comes from the
/// catalog, never a literal.
#[cfg(linked_section_pools)]
fn retired_notice(name: &str) -> String {
    format!("BUSBAR-3029: {name} is set; busbar 1.6 ")
}

/// `needles` appear in `line` in this order, case-insensitively: the busbar-release FIX cell's
/// `(?i)a[^\n]*b[^\n]*c` match, on one line.
#[cfg(linked_section_pools)]
fn line_has_in_order(line: &str, needles: &[&str]) -> bool {
    let line = line.to_ascii_lowercase();
    let mut rest = line.as_str();
    needles.iter().all(|needle| {
        let needle = needle.to_ascii_lowercase();
        match rest.find(&needle) {
            Some(at) => {
                rest = &rest[at + needle.len()..];
                true
            }
            None => false,
        }
    })
}

/// docs/migration-1.6.md:192-200: boot says one BUSBAR-3029 line for a set retired variable "before
/// configuration migration or validation"; `BUSBAR_WORKER_THREADS` chooses the worker count over
/// `advanced.worker_threads`, as 1.5.5 ordered it. The bad key still refuses the boot, and nothing
/// is migrated first.
#[cfg(linked_section_pools)]
#[test]
fn boot_says_a_set_retired_worker_threads_variable_before_config_migration() {
    let dir = fixture_dir("retired-workers-boot");
    write_configs(&dir, "goovernance: {}\n");
    let out = command(&dir)
        .env("BUSBAR_WORKER_THREADS", "4")
        .output()
        .expect("run busbar");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(1),
        "boot refuses the bad key: {stderr}"
    );
    let lines: Vec<&str> = stderr.lines().collect();
    let said = lines.iter().position(|line| {
        line.contains(&retired_notice("BUSBAR_WORKER_THREADS"))
            && line.contains("advanced.worker_threads")
    });
    let refused = lines.iter().position(|line| line.contains("goovernance"));
    assert!(
        matches!((said, refused), (Some(said), Some(refused)) if said < refused),
        "the retired variable is said once, before the configuration is judged: {stderr}"
    );
    assert!(std::fs::read_to_string(dir.join("config.yaml"))
        .unwrap()
        .contains("goovernance"));
    assert!(
        !dir.join("config.yaml.1.5.5").exists(),
        "no migration backup before refusal"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
/// docs/migration-1.6.md:192-202 (and docs/configuration.md:89-95): `--validate` says one BUSBAR-3029
/// line for each retired variable that is set, in the table's order, never echoing its value, naming
/// what 1.6 does with it and its current configuration, and goes on.
fn validate_says_each_retired_launch_variable_once_and_goes_on() {
    let dir = fixture_dir("retired-env-validate");
    write_configs(&dir, "");
    let catalog = dir.join("providers.yaml");
    let catalog = catalog.to_str().unwrap();
    let retired: [(&str, &str, &str); 4] = [
        ("BUSBAR_PROVIDERS", catalog, "providers_file"),
        ("BUSBAR_WORKER_THREADS", "4", "advanced.worker_threads"),
        ("BUSBAR_UPSTREAM_HTTP1_ONLY", "", "outbound.http1_only"),
        (
            "BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE",
            "1",
            "outbound.h2_prior_knowledge",
        ),
    ];
    let run = |set: &[(&str, &str)]| {
        let mut c = command(&dir);
        for (name, _, _) in retired {
            c.env_remove(name);
        }
        for (name, value) in set {
            c.env(name, value);
        }
        let out = c.arg("--validate").output().expect("run busbar --validate");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    let all: Vec<(&str, &str)> = retired.iter().map(|(n, v, _)| (*n, *v)).collect();
    let (code, stderr) = run(&all);
    assert_eq!(code, 0, "a 1.5.5 launcher still starts: {stderr}");
    let banner = "BUSBAR-3029";
    let notices: Vec<&str> = stderr.lines().filter(|l| l.contains(banner)).collect();
    assert_eq!(
        notices.len(),
        retired.len(),
        "one notice per variable: {stderr}"
    );
    for (line, (name, value, key)) in notices.iter().zip(retired) {
        assert!(
            line.contains(&retired_notice(name)) && line.contains(key),
            "table order, each naming what 1.6 does; expected {name} -> {key}, got: {line}"
        );
        assert!(
            value.len() < 2 || !line.contains(value),
            "the notice never echoes the value: {line}"
        );
    }
    assert!(
        notices
            .iter()
            .any(|line| line_has_in_order(line, &["BUSBAR_PROVIDERS", "providers.yaml"])),
        "the busbar-release FIX cell's match must hold: {stderr}"
    );

    let (code, stderr) = run(&[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        !stderr.contains(banner),
        "nothing set, nothing reported: {stderr}"
    );

    let (code, stderr) = run(&[("BUSBAR_PROVIDERS", "")]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        !stderr.contains(banner),
        "an empty BUSBAR_PROVIDERS selected nothing, so it is not reported: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn write_configs_with_api_key(dir: &Path, api_key_yaml: &str, extra: &str) {
    std::fs::write(
        dir.join("providers.yaml"),
        r#"mock:
  protocol: anthropic
  base_url: "http://127.0.0.1:9"
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:0"
store: {{module: memory}}
providers:
  mock:
    api_key: {api_key_yaml}
pools:
  models:
    test-model:
      provider: mock
{auth}{extra}"#,
            auth = auth_unless_written(extra)
        ),
    )
    .unwrap();
}

#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_a_provider_api_key_that_does_not_resolve() {
    let dir = fixture_dir("apikey-unresolvable");
    let unset = UNSET_INTERPOLATION_VAR;
    write_configs_with_api_key(&dir, &format!("{{ env: {unset} }}"), "");
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1, "an unresolvable api_key fails validate: {stdout}");
    assert!(
        stderr.contains("providers.mock.api_key"),
        "the refusal names the field: {stderr}"
    );
    assert!(
        stderr.contains(&format!("env:{unset}")),
        "the refusal names the reference: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_accepts_api_key_none_for_a_keyless_upstream() {
    let dir = fixture_dir("apikey-none");
    write_configs_with_api_key(&dir, "none", "");
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 0, "`api_key: none` is valid: {stderr}");
    assert!(stdout.contains("ok: config valid"), "got {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_refuses_none_on_a_secret_that_requires_a_credential() {
    let dir = fixture_dir("none-on-signing-key");
    write_configs_with_api_key(
        &dir,
        "{ env: MOCK_KEY }",
        "auth:\n  signing_key: none\n  chain: [keys]\n",
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1, "`none` on a signing key is refused: {stdout}");
    assert!(
        stderr.contains("auth.signing_key") && stderr.contains("NO credential"),
        "the refusal names the field and why `none` is wrong there: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_decisions)]
fn write_decisions_configs(dir: &Path, protocol: &str, decisions_yaml: &str) {
    // These cases exercise provider references and grammar, using a synthetic fixture model
    // declared with this fixture contract on 2026-11-09, not metadata for a provider model.
    // Leave scalar/typo sections intact so their intended parser failures remain visible.
    use busbar_plugin_sdk::yaml::{self, prelude::*};
    let mut fixture: Value = yaml::from_str(decisions_yaml).unwrap();
    let aliases: Option<Vec<String>> = fixture
        .get("decisions")
        .and_then(|section| section.get("models"))
        .and_then(Value::as_mapping)
        .map(|models| {
            models
                .keys()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        });
    let decisions_yaml = if let Some(aliases) = aliases {
        let catalog: std::collections::BTreeMap<_, _> = aliases.into_iter().map(|alias| {
            (alias, busbar_plugin_sdk::json::json!({
                "description": "Busbar Decisions CLI validation fixture (not a provider model)",
                "release_date": "2026-11-09",
            }))
        }).collect();
        *fixture.at_mut("decisions").at_mut("catalog") = yaml::to_value(&catalog).unwrap();
        *fixture.at_mut("decisions").at_mut("ingress") =
            yaml::from_str("{listen: '127.0.0.1:0'}").unwrap();
        // The document is stamped 1.6: the plaintext loopback upstream is admitted by the plane's own
        // acceptance, nothing is migrated to supply one.
        *fixture.at_mut("decisions").at_mut("insecure_transport") =
            yaml::from_str("{accept: plaintext, reason: 'loopback test upstream'}").unwrap();
        yaml::to_string(&fixture).unwrap()
    } else {
        decisions_yaml.to_owned()
    };
    std::fs::write(
        dir.join("providers.yaml"),
        format!(
            // No `error_map`: a decisions entry writes none (docs/providers.md:214, the LLM plane owns
            // that key), and an unreached LLM entry needs none (it is optional, docs/providers.md:13).
            r#"mock:
  protocol: {protocol}
  base_url: "http://127.0.0.1:9"
"#
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            // A current 1.6 document (`config_version: 1`): 1.5.5 had no `decisions:` section, so this
            // fixture is never an upgrade, and 1.6 has no top-level `models:`.
            r#"config_version: 1
listen: "127.0.0.1:0"
store: {{module: memory}}
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
auth:
  chain: [anonymous]
{decisions_yaml}"#
        ),
    )
    .unwrap();
}

#[cfg(linked_section_decisions)]
fn door_dialect() -> String {
    let dir = fixture_dir("decisions-dialect-probe");
    write_decisions_configs(
        &dir,
        "bogus",
        "decisions:\n  models:\n    verdicts:\n      provider: mock\n",
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        code, 1,
        "a foreign dialect on the plane is refused: {stderr}"
    );
    // BUSBAR-3128 lists the valid choices (docs/errors/1.6/BUSBAR-3128.md); the decisions plane declares
    // `jev`, `nanojev`, `gemini-decisions` and `openai-decisions` (docs/providers.md:11).
    let spoken = stderr
        .split("this plane speaks only: ")
        .nth(1)
        .and_then(|rest| rest.split(". ").next())
        .unwrap_or_else(|| panic!("the refusal names the dialects the plane speaks: {stderr}"));
    let mut protocols: Vec<&str> = spoken.split(',').map(str::trim).collect();
    protocols.sort();
    assert_eq!(
        protocols,
        ["gemini-decisions", "jev", "nanojev", "openai-decisions"],
        "the plane's four dialects: {stderr}"
    );
    "jev".to_owned()
}

#[cfg(linked_section_decisions)]
#[test]
fn validate_ok_on_a_good_decisions_config() {
    let dir = fixture_dir("decisions-ok");
    write_decisions_configs(
        &dir,
        &door_dialect(),
        "decisions:\n  models:\n    verdicts:\n      provider: mock\n",
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "a good decisions config validates: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("ok: config valid"), "got {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_decisions)]
#[test]
fn validate_ok_on_a_config_in_the_planes_second_dialect() {
    let dir = fixture_dir("plane-ok-second-dialect");
    write_decisions_configs(
        &dir,
        "nanojev",
        "decisions:\n  models:\n    verdicts:\n      provider: mock\n",
    );
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "a config in the second dialect validates: stdout={stdout} stderr={stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_decisions)]
#[test]
fn validate_refuses_a_decisions_model_naming_an_undefined_provider() {
    let dir = fixture_dir("decisions-badprovider");
    write_decisions_configs(
        &dir,
        &door_dialect(),
        "decisions:\n  models:\n    verdicts:\n      provider: ghost\n",
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 1,
        "an undefined provider reference fails validate: {stderr}"
    );
    assert!(
        stderr.contains("decisions.models.verdicts.provider"),
        "the refusal names the key path: {stderr}"
    );
    assert!(
        stderr.contains("ghost"),
        "the refusal names the bad value: {stderr}"
    );
    assert!(
        stderr.contains("mock"),
        "the refusal names the valid choices: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_decisions)]
#[test]
fn validate_refuses_a_decisions_hook_naming_an_undefined_hook() {
    let dir = fixture_dir("decisions-badhook");
    write_decisions_configs(
        &dir,
        &door_dialect(),
        "decisions:\n  models:\n    verdicts:\n      provider: mock\n  hooks: [ghost-hook]\n",
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 1,
        "an undefined hook reference fails validate: {stderr}"
    );
    assert!(
        stderr.contains("decisions.hooks"),
        "the refusal names the key path: {stderr}"
    );
    assert!(
        stderr.contains("ghost-hook"),
        "the refusal names the bad value: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_decisions)]
#[test]
fn validate_refuses_a_decisions_model_whose_provider_speaks_a_foreign_dialect() {
    let dir = fixture_dir("decisions-baddialect");
    write_decisions_configs(
        &dir,
        "anthropic",
        "decisions:\n  models:\n    verdicts:\n      provider: mock\n",
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 1,
        "a dialect the plane does not speak fails closed: {stderr}"
    );
    assert!(
        stderr.contains("decisions.models.verdicts.provider"),
        "the refusal names the key path: {stderr}"
    );
    assert!(
        stderr.contains("anthropic"),
        "the refusal names the resolved dialect: {stderr}"
    );
    let dialect = door_dialect();
    assert!(
        stderr.contains(&dialect),
        "the refusal names the dialect the plane speaks (`{dialect}`): {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_decisions)]
#[test]
fn validate_refuses_a_decisions_block_its_door_does_not_accept() {
    for (case, block, member) in [
        ("scalar", "decisions: \"hello\"\n", None),
        (
            "typo",
            "decisions:\n  modles:\n    verdicts:\n      provider: mock\n",
            Some("modles"),
        ),
    ] {
        let dir = fixture_dir(&format!("decisions-door-{case}"));
        write_decisions_configs(&dir, &door_dialect(), block);
        let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, 1, "{case}: the door refuses the block: {stderr}");
        assert!(
            stderr.contains("decisions"),
            "{case}: the refusal names the block: {stderr}"
        );
        if let Some(member) = member {
            assert!(
                stderr.contains(member),
                "{case}: the refusal names the member: {stderr}"
            );
        }
    }
}

/// The words the loaded planes declare (docs/providers.md:11): the LLM plane's and the decisions
/// plane's, each of which a refusal must name.
#[cfg(all(linked_section_decisions, linked_section_pools))]
const DECLARED_WORDS: [&str; 11] = [
    "anthropic",
    "openai",
    "gemini",
    "bedrock",
    "responses",
    "cohere",
    "bedrock-invoke",
    "jev",
    "nanojev",
    "gemini-decisions",
    "openai-decisions",
];

/// docs/providers.md:11: "A word no loaded plane declares is refused when a model reaches the entry,
/// and the refusal names the supported words"; the line is BUSBAR-3126's
/// (docs/errors/1.6/BUSBAR-3126.md: "has unknown protocol '<p>': must be one of: <words>").
#[cfg(all(linked_section_decisions, linked_section_pools))]
#[test]
fn validate_unknown_protocol_names_the_words_the_loaded_planes_declare() {
    let dir = fixture_dir("bogus-protocol-no-decisions");
    write_decisions_configs(&dir, "bogus", "");
    // The fixture is a stamped 1.6 document (2b04f8362b dropped its top-level `models: {}`), so the model that
    // reaches the entry is written in the llm plane's `pools:` block.
    let mut config = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
    assert!(
        !config.contains("\npools:"),
        "the fixture writes no pools block of its own: {config}"
    );
    config.push_str("pools:\n  models:\n    test-model:\n      provider: mock\n");
    std::fs::write(dir.join("config.yaml"), config).unwrap();
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1, "an unknown protocol fails validate: {stderr}");
    let listed = stderr
        .split("provider 'mock' has unknown protocol 'bogus': must be one of: ")
        .nth(1)
        .and_then(|rest| rest.split(". ").next())
        .unwrap_or_else(|| panic!("BUSBAR-3126's line names the supported words: {stderr}"));
    let words: Vec<&str> = listed.split(',').map(str::trim).collect();
    for word in DECLARED_WORDS {
        assert!(words.contains(&word), "`{word}` is named: {stderr}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// docs/providers.md:211-212: "the plane that declares the word judges the entry", and even an entry whose
/// word no loaded plane declares "does nothing until a decisions model names it". An entry in the decisions
/// plane's own word, reached by no model and with no decisions section, validates.
#[cfg(all(linked_section_decisions, linked_section_pools))]
#[test]
fn validate_accepts_an_unreached_entry_in_a_loaded_planes_word() {
    let dir = fixture_dir("plane-protocol-no-section");
    let dialect = door_dialect();
    write_decisions_configs(&dir, &dialect, "");
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(
        code, 0,
        "an unreached entry in a declared word validates: {stdout}{stderr}"
    );
    assert!(stdout.contains("ok: config valid"), "{stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_selects_a_dropped_plugin_without_opening_it_and_reports_in_1_5_5s_words() {
    let dir = fixture_dir("stated");
    let name = plugins::native_image(&real_image("BUSBAR_TEST_SQLITE_CDYLIB")).name;
    let alias = write_real_image(&dir, "store", "BUSBAR_TEST_SQLITE_CDYLIB", None);
    for config in [
        format!(
            "{}store:\n  module: {alias}\n",
            pinned_plugins_block(&dir, true, &image_archive("BUSBAR_TEST_SQLITE_CDYLIB"))
        ),
        pinned_plugins_block(&dir, true, &image_archive("BUSBAR_TEST_SQLITE_CDYLIB")),
    ] {
        write_configs(&dir, &config);
        let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
        assert_eq!(code, 0, "stderr={stderr}");
        assert!(
            stdout.contains("  plugins:   enabled — 1 validated, 0 skipped (untrusted) in '"),
            "got {stdout}"
        );
        for out in [&stdout, &stderr] {
            assert!(
                !out.contains(&format!("plugin: {name}"))
                    && !out.contains("selected as")
                    && !out.contains("not used by this config"),
                "--validate printed a line 1.5.5 never printed: {out}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_a_selected_plugin_built_for_another_host() {
    use busbar_plugin_sdk::types::KindCode;
    let dir = fixture_dir("stated-abi");
    let abi = busbar_plugin_sdk::versions::abi_of(KindCode::Store) + 1;
    let name = plugins::native_image(&real_image("BUSBAR_TEST_SQLITE_CDYLIB")).name;
    let alias = write_real_image(&dir, "store", "BUSBAR_TEST_SQLITE_CDYLIB", Some(abi));
    write_configs(
        &dir,
        &format!(
            "{}store:\n  module: {alias}\n",
            pinned_plugins_block(&dir, true, &image_archive("BUSBAR_TEST_SQLITE_CDYLIB"))
        ),
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains(&name) && stderr.contains("rebuild the plugin against the 1.6.0 SDK"),
        "got {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A dropped image that is not a library does not admit, so boot refuses it and `--validate` reports the same
/// refusal, naming the plugin: validate matches boot (owner decision D27).
#[test]
fn validate_refuses_a_dropped_image_that_is_not_a_library_naming_the_plugin() {
    let dir = fixture_dir("not-a-library");
    write_tarball(
        &dir,
        "docstore.tar.gz",
        "busbar-store-docstore",
        "docstore",
        b"not a library",
    );
    write_configs(
        &dir,
        &format!(
            "{}store:\n  module: docstore\n",
            plugins_block(&dir, true, true)
        ),
    );
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1, "a non-admitting image refuses: {stderr}");
    assert!(
        stderr.contains("busbar-store-docstore"),
        "names the plugin: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// One `--validate` of provider `entra` (`auth: oauth-client-credentials`, a well-formed `client_id:client_secret`
/// pair from a file) whose `token_url` is `token_url`. `stamped`: a 1.6 document (`config_version: 1`, nothing
/// is converted); else a 1.5.5 document the upgrade converts first. `acceptance`: the entry carries
/// `insecure_transport: { accept: plaintext, reason }`. Answers the exit code and stdout+stderr, with no
/// credential value in it.
#[cfg(linked_section_pools)]
fn validate_token_url(token_url: &str, stamped: bool, acceptance: bool) -> (i32, String) {
    let dir = fixture_dir("token-url");
    std::fs::write(
        dir.join("providers.yaml"),
        "entra:\n  protocol: openai\n  base_url: \"https://res.example.com\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("pair.txt"),
        format!("client-id:{LANE_PAIR_SECRET}"),
    )
    .unwrap();
    let accepted = if acceptance {
        "    insecure_transport: { accept: plaintext, reason: \"token sidecar on this host\" }\n"
    } else {
        ""
    };
    let (head, models) = if stamped {
        (
            "config_version: 1\nauth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \
             \"*\": { allowed_pools: [test-model] }\n",
            "pools:\n  models:\n    test-model:\n      provider: entra\n",
        )
    } else {
        (
            // 1.5.5 had no deny-by-default chain; an empty one is what validate_lane writes too.
            "auth: { chain: [] }\n",
            "models:\n  test-model:\n    provider: entra\n",
        )
    };
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "{head}listen: \"127.0.0.1:0\"\nstore: {{module: memory}}\nproviders:\n  entra:\n    \
             api_key: {{ file: \"{}\" }}\n    auth: oauth-client-credentials\n    token_url: \
             \"{token_url}\"\n    scope: \"api://x/.default\"\n{accepted}{models}",
            dir.join("pair.txt").display()
        ),
    )
    .unwrap();
    if !stamped {
        let _ = common::boot::migrate(&dir.join("config.yaml"));
    }
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    let _ = std::fs::remove_dir_all(&dir);
    let out = format!("stdout={stdout} stderr={stderr}");
    assert_no_lane_credential(&out);
    (code, out)
}

/// No address is exempt (SEC-2): a plaintext `token_url` without an acceptance is refused, on a public host and
/// on loopback. The one carried case is a 1.5.5 document's loopback `token_url`, for which the upgrade writes the
/// audited acceptance (UD-60, UPG-FIX-5); a public one gets none and stays refused. Toward a public host the
/// oauth binding itself refuses it first (busbar-auth-oauth 64ff4fe judges its endpoint before reading any
/// credential), naming the key and the host; toward loopback the binding admits it and core's BUSBAR-3160 refuses.
#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_an_http_token_url_on_any_host() {
    for stamped in [true, false] {
        let (code, out) =
            validate_token_url("http://token.example.com/oauth2/token", stamped, false);
        assert_ne!(code, 0, "stamped={stamped}: {out}");
        assert!(
            out.contains("provider 'entra' oauth-client-credentials binding")
                && out.contains("settings.token_url: must use https (host token.example.com)"),
            "stamped={stamped}: an http token_url on a public host is refused at --validate: {out}"
        );
    }
    let (code, out) = validate_token_url("http://127.0.0.1:9/oauth2/token", true, false);
    assert_ne!(code, 0, "{out}");
    assert!(
        out.contains("BUSBAR-3160"),
        "loopback is not exempt without an acceptance: {out}"
    );
}

/// OAUTH-LOOPBACK-KEY: `providers.<p>.insecure_transport` is the acceptance of the outbound binding core opens
/// for the provider, so its loopback plaintext token endpoint validates; a 1.5.5 document gets it written by
/// the upgrade.
#[cfg(linked_section_pools)]
#[test]
fn validate_accepts_a_loopback_http_token_url_under_the_providers_acceptance() {
    for url in [
        "http://127.0.0.1:9/oauth2/token",
        "http://localhost:9/oauth2/token",
    ] {
        let (code, out) = validate_token_url(url, true, true);
        assert_eq!(code, 0, "{url}: the provider's acceptance admits it: {out}");
        let (code, out) = validate_token_url(url, false, false);
        assert_eq!(
            code, 0,
            "{url}: the upgrade carries 1.5.5's loopback token_url: {out}"
        );
    }
}

/// Plaintext toward a host that is not loopback is never accepted for a token endpoint, whatever the entry
/// says: the acceptance itself is refused (BUSBAR-3163), on a private and on a public host.
#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_a_providers_acceptance_toward_a_host_that_is_not_loopback() {
    for url in [
        "http://10.0.0.5/oauth2/token",
        "http://token.example.com/oauth2/token",
    ] {
        for stamped in [true, false] {
            let (code, out) = validate_token_url(url, stamped, true);
            assert_ne!(code, 0, "{url} stamped={stamped}: {out}");
            assert!(
                out.contains(
                    "BUSBAR-3163: providers.entra.insecure_transport is set, but the provider's \
                     token_url is not on a loopback host"
                ),
                "{url} stamped={stamped}: the acceptance is refused: {out}"
            );
        }
    }
}

#[test]
fn validate_and_boot_refuse_a_reference_at_an_undeclared_plugin_field() {
    let dir = fixture_dir("undeclared-secret-ref");
    write_configs(
        &dir,
        "store:\n  module: memory\n  settings:\n    pool:\n      path: { env: MOCK_KEY }\n",
    );
    let refused = |all: &str| {
        all.contains("store.settings.pool.path")
            && all.contains("'memory'")
            && all.contains("did not declare it as a secret")
            && all.contains("write the value itself")
            && !all.contains("test-key-value")
    };
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    let all = format!("{stdout}{stderr}");
    assert_eq!(code, 1, "--validate must refuse: {all}");
    assert!(refused(&all), "--validate's sentence: {all}");

    let boot_out = dir.join("boot.out");
    let boot_err = dir.join("boot.err");
    let mut child = Command::new(common::boot::exe())
        .env("MOCK_KEY", "test-key-value")
        .env(
            "BUSBAR_SIGNING_KEY",
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .stdout(std::fs::File::create(&boot_out).expect("boot stdout file"))
        .stderr(std::fs::File::create(&boot_err).expect("boot stderr file"))
        .spawn()
        .expect("spawn busbar");
    let boot_text = || {
        format!(
            "stdout: {}\nstderr: {}",
            std::fs::read_to_string(&boot_out).unwrap_or_default(),
            std::fs::read_to_string(&boot_err).unwrap_or_default()
        )
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while child.try_wait().expect("poll").is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "boot did not refuse the undeclared reference: it is still running\n{}",
                boot_text()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let status = child.wait().expect("boot status");
    let all = boot_text();
    assert!(!status.success(), "boot must refuse: {all}");
    assert!(refused(&all), "boot's sentence: {all}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_refuses_every_public_url_that_boot_refuses() {
    for (url, needle) in [
        (
            "ftp://127.0.0.1",
            "public_url must be an absolute http(s) URL (got 'ftp://127.0.0.1')",
        ),
        ("https://", "public_url 'https://' has no host"),
        (
            "http://example.com",
            "public_url must use https for a public host (got 'http://example.com')",
        ),
        (
            "https://127.0.0.1/v1",
            "public_url must be a bare origin (scheme://host[:port]) with no path",
        ),
        (
            "https://169.254.169.254",
            "targets a blocked cloud-metadata host '169.254.169.254'",
        ),
    ] {
        let dir = fixture_dir("public-url");
        write_configs(&dir, &format!("public_url: \"{url}\"\n"));
        let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
        assert_eq!(
            code, 1,
            "{url}: --validate must refuse what boot refuses; stdout={stdout} stderr={stderr}"
        );
        assert!(stderr.contains(needle), "{url}: names the rule: {stderr}");
        assert!(!stdout.contains("ok: config valid"), "{url}: {stdout}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    let dir = fixture_dir("public-url-ok");
    write_configs(&dir, "public_url: \"https://busbar.example.com\"\n");
    assert_eq!(
        run_busbar(&dir, &["--validate"]).0,
        0,
        "a bare https origin still validates"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Red (mc1)(1), (i): 1.6.0 has no `--migrate-config` and no `--migrate-overlay`. The boot migrates a
/// 1.5.5 config itself, so each flag is the CLI's own unknown-option usage error, with or without a path.
#[test]
fn the_retired_migrate_flags_are_unknown_options() {
    let dir = fixture_dir("migrate-flags-removed");
    let legacy = dir.join("old-config.yaml");
    std::fs::write(&legacy, "listen: '127.0.0.1:0'\nstore: {module: memory}\n").unwrap();
    let legacy = legacy.to_str().unwrap().to_owned();
    for flag in ["--migrate-config", "--migrate-overlay"] {
        for args in [vec![flag, "x"], vec![flag, legacy.as_str()], vec![flag]] {
            let (code, stdout, error) = run_busbar(&dir, &args);
            assert_eq!(code, 2, "{args:?}: {error}");
            assert!(
                error.contains(&format!("unrecognized argument '{flag}'")),
                "{args:?}: {error}"
            );
            assert!(stdout.is_empty(), "{args:?}: nothing is printed: {stdout}");
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// QE: a pinned publisher key with no point on edwards25519 (`y = 2`: canonical, not small-order) is
/// refused by `--validate` and by boot, with the INVALID text it had before Q9b, not first at the
/// first verify of a plugin signed under it.
#[test]
fn validate_and_boot_refuse_an_off_curve_publisher_key() {
    let dir = fixture_dir("off-curve-publisher");
    write_configs(
        &dir,
        &format!(
            "plugins:\n  enabled: true\n  dir: '{}'\n  trust:\n    publishers:\n      - name: \
             offcurve\n        plugins: [offcurve-store]\n        keys:\n          - public_key: \
             \"0200000000000000000000000000000000000000000000000000000000000000\"\n",
            dir.join("plugins").display()
        ),
    );
    let refused = |all: &str| {
        all.contains(
            "plugins.trust.publishers['offcurve']: invalid ed25519 public key: invalid crypto \
             input: Ed25519 public key is not a canonical curve point",
        )
    };
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    let all = format!("{stdout}{stderr}");
    assert_eq!(code, 1, "--validate must refuse: {all}");
    assert!(refused(&all), "--validate's sentence: {all}");
    assert!(!stdout.contains("ok: config valid"), "{stdout}");

    let mut child = command(&dir)
        .current_dir(&dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn busbar");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while child.try_wait().expect("poll").is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("boot did not refuse the off-curve publisher key: it is still running");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = child.wait_with_output().expect("boot output");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "boot must refuse: {all}");
    assert!(refused(&all), "boot's sentence: {all}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// P095-16 (SECURITY-OWED row 39): `--validate` judges a provider credential's shape for its auth
/// style as boot does, through the linked oauth auth image. One provider `mock` bound under `style`
/// with `api_key` (`{dir}` is the fixture directory); `sa.json` is a service account whose
/// `private_key` is not a key and `pair.txt` a well-formed `client_id:client_secret` pair.
#[cfg(linked_section_pools)]
fn validate_lane(tag: &str, api_key: &str, style: &str, extra: &str) -> (i32, String) {
    let dir = lane_fixture(tag, api_key, style, extra, "");
    let _ = common::boot::migrate(&dir.join("config.yaml"));
    let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
    let _ = std::fs::remove_dir_all(&dir);
    let out = format!("stdout={stdout} stderr={stderr}");
    assert_no_lane_credential(&out);
    (code, out)
}

/// The lane's fixture directory: `stamp` is written first (`config_version: 1\n` makes a stamped 1.6 boot, which
/// converts nothing; empty = a 1.5.5 document).
#[cfg(linked_section_pools)]
fn lane_fixture(tag: &str, api_key: &str, style: &str, extra: &str, stamp: &str) -> PathBuf {
    let dir = fixture_dir(tag);
    // `error_map` is optional (docs/providers.md:13); the LLM plane reaches this entry, so it may carry one.
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: openai\n  base_url: \"https://127.0.0.1:9\"\n  error_map: {}\n",
    )
    .unwrap();
    let api_key = api_key.replace("{dir}", &dir.display().to_string());
    std::fs::write(
        dir.join("sa.json"),
        format!(r#"{{"client_email":"a@b","private_key":"{LANE_PRIVATE_KEY}"}}"#),
    )
    .unwrap();
    std::fs::write(
        dir.join("pair.txt"),
        format!("client-id:{LANE_PAIR_SECRET}"),
    )
    .unwrap();
    // A 1.5.5 document writes its models at the root (the upgrade moves them); a stamped 1.6 one
    // writes them in the llm plane's `pools:` block.
    let models = if stamp.is_empty() {
        "models:\n  test-model:\n    provider: mock\n"
    } else {
        "pools:\n  models:\n    test-model:\n      provider: mock\n"
    };
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "{stamp}listen: \"127.0.0.1:0\"\nadmin_listen: \"127.0.0.1:0\"\n\
             listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
             admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
             auth: {{ chain: [] }}\nstore: {{module: memory}}\nproviders:\n  mock:\n    \
             api_key: {api_key}\n    auth: {style}\n{extra}{models}"
        ),
    )
    .unwrap();
    dir
}

/// No credential value of the lane (the env value, the private-key text, the client secret) appears in `out`.
#[cfg(linked_section_pools)]
fn assert_no_lane_credential(out: &str) {
    for value in ["test-key-value", LANE_PRIVATE_KEY, LANE_PAIR_SECRET] {
        assert!(
            !out.contains(value),
            "a credential value never appears in the output: {out}"
        );
    }
}

/// S-R38 (P077): boot refuses the lane's credential as 1.5.5's boot did (`egress_auth::*::build`), through
/// the linked oauth auth image's `open`. A stamped 1.6 document (nothing is converted), booted for real: it
/// must exit non-zero within the deadline, and its output (stdout and stderr) is returned, with no
/// credential value in it.
#[cfg(linked_section_pools)]
fn boot_lane(tag: &str, api_key: &str, style: &str, extra: &str) -> String {
    let dir = lane_fixture(tag, api_key, style, extra, "config_version: 1\n");
    let mut child = command(&dir)
        .current_dir(&dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn busbar");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while child.try_wait().expect("poll").is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = std::fs::remove_dir_all(&dir);
            panic!("boot did not refuse the {style} credential: it is still running");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = child.wait_with_output().expect("boot output");
    let _ = std::fs::remove_dir_all(&dir);
    let all = format!(
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "boot must refuse: {all}");
    assert_no_lane_credential(&all);
    all
}

#[cfg(linked_section_pools)]
#[test]
fn boot_refuses_a_malformed_oauth_client_credential() {
    let out = boot_lane(
        "boot-cred-shape",
        "{ env: MOCK_KEY }",
        "oauth-client-credentials",
        "    token_url: \"https://127.0.0.1/token\"\n    scope: oracle\n",
    );
    assert!(
        out.contains("client_id:client_secret"),
        "boot names the credential's shape: {out}"
    );
}

#[cfg(linked_section_pools)]
#[test]
fn boot_refuses_a_malformed_jwt_bearer_service_account() {
    let out = boot_lane(
        "boot-bad-key",
        "{ file: \"{dir}/sa.json\" }",
        "jwt-bearer",
        "",
    );
    assert!(
        out.contains("private_key does not base64-decode"),
        "boot names what is wrong with the key, never the key: {out}"
    );
}

#[cfg(linked_section_pools)]
#[test]
fn boot_refuses_an_unmigrated_jwt_bearer_filename_credential() {
    let out = boot_lane(
        "boot-unreadable-key",
        "{ file: \"{dir}/pair.txt\" }",
        "jwt-bearer",
        "",
    );
    assert!(
        out.contains("not a service-account key") && out.contains("api_key: {file: <path>}"),
        "boot asks for an explicit JSON file reference: {out}"
    );
}

/// The private-key text of the lane's malformed service account (never echoed).
#[cfg(linked_section_pools)]
const LANE_PRIVATE_KEY: &str = "witness-not-a-key-51d2";
/// The secret half of the lane's client-credentials pair (never echoed).
#[cfg(linked_section_pools)]
const LANE_PAIR_SECRET: &str = "witness-client-secret-9e04";

#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_a_malformed_oauth_client_credential_as_boot_does() {
    let (code, out) = validate_lane(
        "cred-shape",
        "{ env: MOCK_KEY }",
        "oauth-client-credentials",
        "    token_url: \"https://127.0.0.1/token\"\n    scope: oracle\n",
    );
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("oauth-client-credentials credential")
            && out.contains("client_id:client_secret"),
        "the credential refusal is named: {out}"
    );
}

#[cfg(linked_section_pools)]
#[test]
fn validate_accepts_a_well_formed_oauth_client_credential() {
    let (code, out) = validate_lane(
        "cred-pair",
        "{ file: \"{dir}/pair.txt\" }",
        "oauth-client-credentials",
        "    token_url: \"https://127.0.0.1/token\"\n    scope: oracle\n",
    );
    assert_eq!(code, 0, "{out}");
    // Exact (designer 2A, YAML-3.0-MOVE r3 ruling 4): no refusal of the lane's credential (the
    // sibling refusals' sentence), and the fixture's 1.5.5 `auth: { chain: [] }` is upgraded to the
    // open chain, which the upgrade says in its BUSBAR-8014 line.
    assert!(
        !out.contains("credential (from ") && !out.contains(") is invalid: "),
        "no credential refusal: {out}"
    );
    assert!(
        out.contains("ok: config valid"),
        "the migrated 1.5.5 empty chain validates cleanly: {out}"
    );
}

#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_a_malformed_jwt_bearer_service_account_as_boot_does() {
    let (code, out) = validate_lane("bad-key", "{ file: \"{dir}/sa.json\" }", "jwt-bearer", "");
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("jwt-bearer credential (from ") && out.contains(") is invalid: "),
        "the credential refusal is named: {out}"
    );
}

#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_an_unmigrated_jwt_bearer_filename_credential() {
    let (code, out) = validate_lane(
        "unreadable-key",
        "{ file: \"{dir}/pair.txt\" }",
        "jwt-bearer",
        "",
    );
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("provider 'mock' jwt-bearer credential (from file:")
            && out.contains(") is invalid: service-account JSON is invalid:")
            && out.contains("api_key: {file: <path>}"),
        "the historical filename credential requires an explicit JSON file reference: {out}"
    );
}

/// The four side-by-side examples of docs/configuration.md "The connection library (`providers:`)":
/// an llm model, an MCP server, an A2A agent and a decisions model, each a catalog entry plus the
/// operator's `providers:` line plus the registration that references it. Each is the document the
/// docs print, and each must pass `--validate`.
#[cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions
))]
#[test]
fn the_documented_library_examples_validate() {
    const LLM: (&str, &str) = (
        r#"anthropic:
  protocol: anthropic
  base_url: https://api.anthropic.com
  error_map: {}
"#,
        r#"providers:
  anthropic:
    api_key: { env: MOCK_KEY }
pools:
  models:
    claude-sonnet:
      provider: anthropic
      max_concurrent: 20
  balanced:
    members: [{ model: claude-sonnet }]
"#,
    );
    const MCP: (&str, &str) = (
        r#"microsoft-learn-mcp:
  protocol: mcp
  url: https://learn.microsoft.com/api/mcp
"#,
        r#"providers:
  microsoft-learn-mcp:
    api_key: none
tools:
  format: 2
  resource: { authorization_servers: ["https://auth.internal.example"] }
  servers:
    learn:
      provider: microsoft-learn-mcp
      pin: { mechanism: unpinned }
"#,
    );
    const A2A: (&str, &str) = (
        r#"planner-a2a:
  protocol: a2a
  url: https://planner.vendor.example/a2a
"#,
        r#"providers:
  planner-a2a:
    api_key: none
agents:
  format: 2
  agents:
    planner:
      provider: planner-a2a
      pin: jws_issuer_key
trust:
  agents:
    planner:
      root: { mechanism: jws_issuer_key, key: "MCowBQYDK2VwAyEAwaeFsg2AcaNLErUxrLhnt8SnYLoWai+5JzdzFCWRelI=" }
"#,
    );
    const DECISIONS: (&str, &str) = (
        r#"typesafe:
  protocol: jev
  base_url: https://api.typesafe.ai
"#,
        r#"providers:
  typesafe:
    api_key: { env: MOCK_KEY }
decisions:
  catalog:
    classifier: { description: "Ticket classifier", release_date: "2026-11-19" }
  models:
    classifier:
      provider: typesafe
      upstream_model: classifier-v1
  rate_card:
    classifier: { units: { decision: 1, request: 0, input_tokens: 0, output_tokens: 0 } }
"#,
    );
    for (name, (catalog, sections)) in [
        ("llm", LLM),
        ("mcp", MCP),
        ("a2a", A2A),
        ("decisions", DECISIONS),
    ] {
        let dir = fixture_dir(&format!("library-{name}"));
        let signing = common::chat_spend::signing_key(&dir);
        std::fs::write(dir.join("providers.yaml"), catalog).unwrap();
        std::fs::write(
            dir.join("config.yaml"),
            format!(
                r#"config_version: 1
listen: "127.0.0.1:0"
admin_listen: "127.0.0.1:0"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {{module: memory}}
public_url: "http://127.0.0.1:8080"
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "4606f820976e47173f48635169edd849304753124fea1ce83b559cf0163ebbb9" }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
{sections}"#,
                signing = signing.display(),
            ),
        )
        .unwrap();
        let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
        assert_eq!(
            code, 0,
            "the documented {name} example must validate: stdout={stdout} stderr={stderr}"
        );
        assert!(stdout.contains("ok: config valid"), "{name}: {stdout}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// CHANGELOG 1.6.0 (a model entry): a model naming `provider:` takes its connection from that
/// entry, so any other key on the model is refused: "unknown field `<key>`".
#[cfg(all(linked_section_decisions, linked_section_pools))]
#[test]
fn a_model_naming_its_provider_states_no_other_protocol_and_no_unknown_key() {
    let dir = fixture_dir("model-unknown-key");
    write_decisions_configs(&dir, "anthropic", "");
    let mut config = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
    assert!(!config.contains("\npools:"), "{config}");
    config.push_str(
        "pools:\n  models:\n    test-model:\n      provider: mock\n      frobnicate: 1\n",
    );
    std::fs::write(dir.join("config.yaml"), config).unwrap();
    let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
    assert_eq!(code, 1, "an unknown model key fails validate: {stderr}");
    assert!(
        stderr.contains("unknown field `frobnicate`"),
        "the refusal names the key: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// CHANGELOG Q66: a provider's unknown-key refusal names the key and the options of that
/// provider's dialect, so two dialects list different option sets.
#[cfg(all(linked_section_decisions, linked_section_pools))]
#[test]
fn validate_unknown_provider_key_names_the_key_and_the_options_of_the_providers_dialect() {
    let refusal = |protocol: &str| {
        let dir = fixture_dir(&format!("bogus-key-{protocol}"));
        write_decisions_configs(&dir, protocol, "");
        let mut providers = std::fs::read_to_string(dir.join("providers.yaml")).unwrap();
        providers.push_str("  bogus_key: 1\n");
        std::fs::write(dir.join("providers.yaml"), providers).unwrap();
        let mut config = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
        config.push_str("pools:\n  models:\n    test-model:\n      provider: mock\n");
        std::fs::write(dir.join("config.yaml"), config).unwrap();
        let (code, _stdout, stderr) = run_busbar(&dir, &["--validate"]);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            code, 1,
            "{protocol}: an unknown provider key fails validate: {stderr}"
        );
        stderr
    };
    let anthropic = refusal("anthropic");
    let openai = refusal("openai");
    for (protocol, stderr) in [("anthropic", &anthropic), ("openai", &openai)] {
        assert!(
            stderr.contains("bogus_key"),
            "{protocol} names the key: {stderr}"
        );
        assert!(
            stderr.contains("expected"),
            "{protocol} lists its options: {stderr}"
        );
    }
    let options = |stderr: &str| {
        stderr
            .split("expected")
            .nth(1)
            .unwrap_or_default()
            .to_owned()
    };
    assert_ne!(
        options(&anthropic),
        options(&openai),
        "each dialect lists its own options"
    );
}

/// docs/operations.md: `--validate` resolves the `env:` signing key and fails on one that does not resolve, or
/// that is no 32-byte secret, as boot does; the value is never printed.
#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_a_signing_key_that_boot_refuses() {
    let dir = fixture_dir("sk-unusable");
    write_configs(
        &dir,
        "auth:\n  chain:\n    - keys\n  signing_key: { env: BUSBAR_SIGNING_KEY }\nidentity-providers:\n  admin-tokens: { module: admin-tokens, settings: { sha256: \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\" } }\n",
    );
    for value in [None, Some("not-a-32-byte-key")] {
        let mut validate = command(&dir);
        match value {
            None => validate.env_remove("BUSBAR_SIGNING_KEY"),
            Some(value) => validate.env("BUSBAR_SIGNING_KEY", value),
        };
        let out = validate.arg("--validate").output().expect("run busbar");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{value:?}: {stderr}");
        assert!(stderr.contains("auth.signing_key"), "{value:?}: {stderr}");
        assert!(!stderr.contains("not-a-32-byte-key"), "{stderr}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// docs/configuration.md: a signing key a secret module serves is resolved by the module at boot, so `--validate` judges
/// only whether the module is admitted, for the signing key and the verify-only keys alike.
#[cfg(linked_section_pools)]
#[test]
fn validate_accepts_a_signing_key_an_admitted_secret_module_serves() {
    let dir = fixture_dir("sk-module");
    let key = dir.join("signing.key");
    std::fs::write(&key, [7u8; 32]).expect("write the key file");
    let validated = |older: &str| {
        write_configs(
            &dir,
            &format!(
                "auth:\n  chain:\n    - keys\n  signing_key: {{ module: file, settings: {{ path: \"{}\" }} }}\n{older}identity-providers:\n  admin-tokens: {{ module: admin-tokens, settings: {{ sha256: \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\" }} }}\n",
                key.display()
            ),
        );
        run_busbar(&dir, &["--validate"])
    };
    let (code, stdout, stderr) = validated("");
    assert_eq!(code, 0, "{stdout} {stderr}");

    let older = "  signing_keys_verify_only:\n    - { module: nowhere, settings: {} }\n";
    let (code, stdout, stderr) = validated(older);
    assert_eq!(code, 1, "{stdout} {stderr}");
    assert!(
        stderr.contains("auth.signing_keys_verify_only")
            && stderr.contains("'nowhere' is not admitted"),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// docs/operations.md: `--validate` resolves `tls.cert` and `tls.key` and refuses what boot refuses them for.
#[cfg(linked_section_pools)]
#[test]
fn validate_refuses_listener_tls_that_boot_refuses() {
    let dir = fixture_dir("tls-unusable");
    let absent = dir.join("absent.pem");
    let junk = dir.join("junk.pem");
    std::fs::write(&junk, "not a certificate").unwrap();
    for (pem, why) in [(&absent, "absent.pem"), (&junk, "contains no certificates")] {
        write_configs(
            &dir,
            &format!(
                "tls:\n  cert: {{ file: \"{0}\" }}\n  key: {{ file: \"{0}\" }}\n",
                pem.display()
            ),
        );
        let (code, stdout, stderr) = run_busbar(&dir, &["--validate"]);
        assert_eq!(code, 1, "{stdout} {stderr}");
        assert!(
            stderr.contains("TLS configuration error for '127.0.0.1:0'") && stderr.contains(why),
            "{stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A reader that is gone is a write error the run reports (exit 1), never a panic.
#[cfg(all(unix, linked_section_pools))]
#[test]
fn validate_into_a_closed_pipe_reports_the_write_error() {
    let dir = fixture_dir("closed-pipe");
    write_configs(&dir, "");
    let mut child = command(&dir)
        .arg("--validate")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn busbar");
    drop(child.stdout.take());
    let out = child.wait_with_output().expect("wait for busbar");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("cannot write to stdout"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A config path that cannot be read is a failure: the list printed lacks the operator's additions.
#[test]
fn print_metadata_blocklist_fails_on_a_named_config_that_cannot_be_read() {
    let dir = fixture_dir("blocklist-mistyped");
    let mistyped = dir.join("confg.yaml");
    let path = mistyped.display().to_string();
    let (code, stdout, stderr) = run_busbar(&dir, &["-c", &path, "--print-metadata-blocklist"]);
    assert_eq!(code, 1, "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("169.254.0.0/16"), "{stdout}");
    assert!(
        stderr.contains("BUSBAR-3014") && stderr.contains(&path),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
