// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::log_scanned_rows;
use crate::audit::auditlog::{
    ensure_global_audit_stream_registered, plugin_refusal_resource, PluginRefusal, AUDIT_LOG,
    PLUGIN_REFUSAL_PRINCIPAL,
};
use busbar_contract::plugin_rows::{NeedLevel, Row, Skipped, Trust};

#[tokio::test]
async fn a_trust_policy_skip_seals_one_plugin_trust_record() {
    ensure_global_audit_stream_registered().await;

    let row = Skipped {
        file: "bind-audit-trust-probe.tar.gz".into(),
        name: "bind-audit-probe".into(),
        alias: "bind-audit-probe".into(),
        reason: "unknown publisher 'acme|key.create|x'; refusing to load".into(),
        code: "unknown_publisher",
    };

    log_scanned_rows(&[], &[row], &[], "/plugins");

    let resource =
        plugin_refusal_resource("file", "bind-audit-trust-probe.tar.gz", "unknown_publisher");
    assert_eq!(
        resource,
        "plugin:file/bind-audit-trust-probe.tar.gz#unknown_publisher"
    );
    crate::audit::auditlog::flush_pending()
        .await
        .expect("native refusal audit confirmed");
    let sealed = AUDIT_LOG.list_filtered(
        0,
        usize::MAX,
        Some(PluginRefusal::Trust.action()),
        Some(&resource),
    );
    assert_eq!(sealed.len(), 1, "one record per skip: {sealed:?}");
    assert_eq!(sealed[0].outcome, "rejected");
    assert_eq!(sealed[0].principal, PLUGIN_REFUSAL_PRINCIPAL);
}

#[tokio::test]
async fn an_unverified_load_seals_one_degraded_plugin_trust_record() {
    ensure_global_audit_stream_registered().await;
    let row = Row {
        file: "item1-unsigned-probe.tar.gz".into(),
        key: "item1-unsigned-probe".into(),
        name: "item1-unsigned-probe".into(),
        alias: "item1-unsigned-probe".into(),
        kind: "store".into(),
        version: "1.0.0".into(),
        abi_version: 3,
        trust: Trust::Allowed {
            reason: "plugin manifest is unsigned|x; loaded because allow_untrusted is set".into(),
            setting: "allow_untrusted",
        },
        ephemeral: false,
        provenance: busbar_contract::plugin_rows::Provenance::Directory,
        needs_prompt: NeedLevel::No,
        needs_user: NeedLevel::No,
        settings_schema: None,
    };

    log_scanned_rows(&[row], &[], &[], "/plugins");

    let resource =
        plugin_refusal_resource("file", "item1-unsigned-probe.tar.gz", "allow_untrusted");
    crate::audit::auditlog::flush_pending()
        .await
        .expect("native refusal audit confirmed");
    let sealed = AUDIT_LOG.list_filtered(
        0,
        usize::MAX,
        Some(PluginRefusal::Unverified.action()),
        Some(&resource),
    );
    assert_eq!(
        sealed.len(),
        1,
        "one record per unverified load: {sealed:?}"
    );
    assert_eq!(sealed[0].outcome, "degraded");
    assert_eq!(sealed[0].principal, PLUGIN_REFUSAL_PRINCIPAL);
}

fn allowed_row(file: &str, setting: &'static str) -> Row {
    Row {
        file: file.into(),
        key: file.into(),
        name: file.into(),
        alias: file.into(),
        kind: "store".into(),
        version: "1.0.0".into(),
        abi_version: 3,
        trust: Trust::Allowed {
            reason: format!("admitted by {setting}"),
            setting,
        },
        ephemeral: false,
        provenance: busbar_contract::plugin_rows::Provenance::Directory,
        needs_prompt: NeedLevel::No,
        needs_user: NeedLevel::No,
        settings_schema: None,
    }
}

/// SEC-4 / PRD-5: the audit record of an opt-in admission names WHICH `plugins.trust` setting
/// admitted the plugin; the unified override covers unsigned and unknown publishers.
#[tokio::test]
async fn each_untrusted_admission_seals_a_record_naming_the_override() {
    ensure_global_audit_stream_registered().await;
    for (file, setting) in [
        ("trust-optin-third-party.tar.gz", "allow_untrusted"),
        ("trust-optin-unsigned.tar.gz", "allow_untrusted"),
    ] {
        log_scanned_rows(&[allowed_row(file, setting)], &[], &[], "/plugins");
        crate::audit::auditlog::flush_pending()
            .await
            .expect("native refusal audit confirmed");
        let sealed = AUDIT_LOG.list_filtered(
            0,
            usize::MAX,
            Some(PluginRefusal::Unverified.action()),
            Some(&plugin_refusal_resource("file", file, setting)),
        );
        assert_eq!(sealed.len(), 1, "{setting}: one record: {sealed:?}");
        assert_eq!(sealed[0].outcome, "degraded");
    }
}

#[tokio::test]
async fn a_retired_key_skip_seals_one_rejected_plugin_trust_record() {
    ensure_global_audit_stream_registered().await;
    let row = Skipped {
        file: "sec-allowuns-retired-probe.tar.gz".into(),
        name: "sec-allowuns-retired-probe".into(),
        alias: "sec-allowuns-retired-probe".into(),
        reason:
            "first-party manifest signed by the RETIRED busbar release key b18395|x (retired); \
         refusing to load it. plugins.trust.allow_untrusted does not admit a retired key"
                .into(),
        code: "retired_key",
    };

    log_scanned_rows(&[], &[row], &[], "/plugins");

    let resource =
        plugin_refusal_resource("file", "sec-allowuns-retired-probe.tar.gz", "retired_key");
    crate::audit::auditlog::flush_pending()
        .await
        .expect("native refusal audit confirmed");
    let sealed = AUDIT_LOG.list_filtered(
        0,
        usize::MAX,
        Some(PluginRefusal::Trust.action()),
        Some(&resource),
    );
    assert_eq!(sealed.len(), 1, "one record per skip: {sealed:?}");
    assert_eq!(sealed[0].outcome, "rejected");
    assert_eq!(sealed[0].principal, PLUGIN_REFUSAL_PRINCIPAL);
    let unverified = AUDIT_LOG.list_filtered(
        0,
        usize::MAX,
        Some(PluginRefusal::Unverified.action()),
        Some(&plugin_refusal_resource(
            "file",
            "sec-allowuns-retired-probe.tar.gz",
            "unverified",
        )),
    );
    assert!(
        unverified.is_empty(),
        "a refused retired-key plugin is never recorded as an unverified load: {unverified:?}"
    );
}

/// Default FIPS policy (`fips_strict: false`): an unattested first-party drop-in loads instead of
/// refusing, emits a `BUSBAR-6022` warning naming `unverified`, and seals a degraded
/// `plugin.fips.non_compliant` audit record.
#[tokio::test]
async fn on_fips_an_unattested_first_party_plugin_loads_with_busbar_6022_and_audit() {
    use busbar_contract::plugin_rows::PluginRows;
    use busbar_plugin_loader::sign::{
        seal_test_artifact, FipsBackend, FirstPartyKey, Manifest, SigningKey, TrustPolicy,
        FIRST_PARTY_PUBLISHER,
    };

    ensure_global_audit_stream_registered().await;
    let file = "fips-unattested-sealed-probe.tar.gz";
    let lib = b"fips unattested first-party probe library; admitted with callouts by default";
    let root = SigningKey::from_bytes(&[61; 32]);
    let manifest = seal_test_artifact(
        &root,
        Manifest {
            name: "fips-unattested-sealed-probe".into(),
            alias: "fips-unattested-sealed-probe".into(),
            kind: "store".into(),
            version: "1.0.0".into(),
            publisher: FIRST_PARTY_PUBLISHER.into(),
            abi_version: busbar_plugin_sdk::versions::abi_of(
                busbar_plugin_sdk::types::KindCode::Store,
            ),
            ..Manifest::default()
        },
        lib,
    );
    let dir = std::env::temp_dir().join(format!(
        "busbar-kernel-fips-unattested-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the plugins dir");
    let tarball = busbar_plugin_loader::tarball::package(&manifest, "libplugin.so", lib)
        .expect("package the probe");
    std::fs::write(dir.join(file), tarball).expect("write the probe tarball");
    let policy = TrustPolicy {
        binary_version: "1.6.0".into(),
        first_party_keys: vec![FirstPartyKey::unnamed(root.verifying_key())],
        ..TrustPolicy::default()
    };
    let registry = {
        let _fips = FipsBackend::link();
        busbar_plugin_loader::scan_and_validate(&dir, &policy)
            .expect("plugins directory scans cleanly under default FIPS posture")
    };
    let _ = std::fs::remove_dir_all(&dir);

    let loadable = PluginRows::loadable(&registry);
    let skipped = PluginRows::skipped(&registry);
    assert_eq!(
        loadable.len(),
        1,
        "default FIPS posture loads an unattested first-party plugin: {loadable:?}"
    );
    assert!(skipped.is_empty(), "no skip expected: {skipped:?}");

    let (heard, _guard) = heard();
    super::log_build(
        super::BuildNote::Scanned {
            rows: &registry,
            copies: &[],
        },
        "/plugins",
    );
    let lines = coded(&heard, "BUSBAR-6022");
    assert_eq!(lines.len(), 1, "one BUSBAR-6022 warning emitted: {lines:?}");
    assert_eq!(lines[0].0, tracing::Level::WARN);
    for word in ["fips-unattested-sealed-probe", "unverified", "FIPS"] {
        assert!(lines[0].1.contains(word), "{word}: {}", lines[0].1);
    }

    let resource = plugin_refusal_resource("file", file, "unverified");
    crate::audit::auditlog::flush_pending()
        .await
        .expect("native callout audit confirmed");
    let sealed = AUDIT_LOG.list_filtered(
        0,
        usize::MAX,
        Some("plugin.fips.non_compliant"),
        Some(&resource),
    );
    assert_eq!(
        sealed.len(),
        1,
        "one degraded plugin.fips.non_compliant audit record: {sealed:?}"
    );
    assert_eq!(sealed[0].outcome, "degraded");
    assert_eq!(sealed[0].principal, PLUGIN_REFUSAL_PRINCIPAL);
}

/// Default FIPS policy (`fips_strict: false`): an unsigned drop-in permitted by
/// `plugins.trust.allow_untrusted: true` is admitted instead of refused `external_crypto`, emits
/// `BUSBAR-6022` alongside `BUSBAR-6003`, and seals one degraded `plugin.fips.non_compliant` audit
/// record.
#[tokio::test]
async fn on_fips_an_unsigned_drop_in_under_allow_untrusted_loads_with_busbar_6022_and_audit() {
    use busbar_contract::plugin_rows::PluginRows;
    use busbar_plugin_loader::sign::{sha256_hex, FipsBackend, Manifest, TrustPolicy};

    ensure_global_audit_stream_registered().await;
    let file = "fips-external-unsigned-probe.tar.gz";
    let lib = b"fips external-plugin probe library; admitted under allow_untrusted with callout";
    let manifest = Manifest {
        name: "fips-external-unsigned-probe".into(),
        alias: "fips-external-unsigned-probe".into(),
        kind: "store".into(),
        version: "1.0.0".into(),
        publisher: "acme".into(),
        abi_version: busbar_plugin_sdk::versions::abi_of(busbar_plugin_sdk::types::KindCode::Store),
        sha256: sha256_hex(lib),
        ..Manifest::default()
    };
    let dir = std::env::temp_dir().join(format!(
        "busbar-kernel-fips-external-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the plugins dir");
    let tarball = busbar_plugin_loader::tarball::package(&manifest, "libplugin.so", lib)
        .expect("package the probe");
    std::fs::write(dir.join(file), tarball).expect("write the probe tarball");
    let policy = TrustPolicy {
        allow_untrusted: true,
        binary_version: "1.6.0".into(),
        ..TrustPolicy::default()
    };
    let registry = {
        let _fips = FipsBackend::link();
        busbar_plugin_loader::scan_and_validate(&dir, &policy)
            .expect("plugins directory scans cleanly under default FIPS posture")
    };
    let _ = std::fs::remove_dir_all(&dir);

    let loadable = PluginRows::loadable(&registry);
    let skipped = PluginRows::skipped(&registry);
    assert_eq!(
        loadable.len(),
        1,
        "default FIPS posture with allow_untrusted loads unsigned plugins: {loadable:?}"
    );
    assert!(skipped.is_empty(), "no skip expected: {skipped:?}");

    let (heard, _guard) = heard();
    super::log_build(
        super::BuildNote::Scanned {
            rows: &registry,
            copies: &[],
        },
        "/plugins",
    );
    assert_eq!(coded(&heard, "BUSBAR-6003").len(), 1);
    let lines = coded(&heard, "BUSBAR-6022");
    assert_eq!(lines.len(), 1, "one BUSBAR-6022 warning emitted: {lines:?}");
    assert_eq!(lines[0].0, tracing::Level::WARN);
    for word in ["fips-external-unsigned-probe", "unverified", "FIPS"] {
        assert!(lines[0].1.contains(word), "{word}: {}", lines[0].1);
    }

    let resource = plugin_refusal_resource("file", file, "unverified");
    crate::audit::auditlog::flush_pending()
        .await
        .expect("native callout audit confirmed");
    let sealed = AUDIT_LOG.list_filtered(
        0,
        usize::MAX,
        Some("plugin.fips.non_compliant"),
        Some(&resource),
    );
    assert_eq!(
        sealed.len(),
        1,
        "one degraded plugin.fips.non_compliant audit record: {sealed:?}"
    );
    assert_eq!(sealed[0].outcome, "degraded");
    assert_eq!(sealed[0].principal, PLUGIN_REFUSAL_PRINCIPAL);
}

/// Default FIPS policy: known non-FIPS stores (`busbar-store-oracle`, `busbar-store-mysql`) load
/// even when attested with `BUSBAR-6022` classified as `known_non_fips` and seal
/// `plugin.fips.non_compliant` audit records.
#[tokio::test]
async fn on_fips_known_non_fips_plugins_load_with_known_non_fips_callout_and_audit() {
    use busbar_contract::plugin_rows::PluginRows;
    use busbar_plugin_loader::release_trust::{
        wire, Attest, KeysDoc, ReleaseKey, Role, Target, TargetsDoc, PLUGINS_ROLE, PLUGIN_TARGET,
    };
    use busbar_plugin_loader::sign::{
        canonical_manifest_bytes, sha256_hex, FipsBackend, FirstPartyKey, Manifest, Signer as _,
        SigningKey, TrustPolicy, FIRST_PARTY_PUBLISHER,
    };

    ensure_global_audit_stream_registered().await;
    let root = SigningKey::from_bytes(&[62; 32]);
    let signer = SigningKey::from_bytes(&[198; 32]);
    let root_key = ReleaseKey::Ed25519(root.verifying_key());
    let signer_pub = ReleaseKey::Ed25519(signer.verifying_key());
    let signer_id = wire::key_id(&signer_pub);
    let expires = wire::parse_time("2100-01-01T00:00:00Z").expect("valid test expiry");
    let keys = KeysDoc {
        version: 1,
        expires,
        keys: [(signer_id.clone(), signer_pub)].into_iter().collect(),
        roles: [(
            PLUGINS_ROLE.into(),
            Role {
                keyids: vec![signer_id.clone()],
                threshold: 1,
            },
        )]
        .into_iter()
        .collect(),
        ..KeysDoc::default()
    };
    let keys_payload = wire::keys_signed(&keys);
    let keys_bytes = wire::canonical(&keys_payload).expect("keys canonicalize");
    let keys_envelope = wire::write_envelope(
        &keys_payload,
        &[(
            wire::key_id(&root_key),
            root.sign(&keys_bytes).to_bytes().to_vec(),
        )],
    )
    .expect("keys envelope encodes");

    let dir = std::env::temp_dir().join(format!(
        "busbar-kernel-fips-known-non-fips-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the plugins dir");

    for (name, alias, file) in [
        ("busbar-store-oracle", "oracle", "oracle-probe.tar.gz"),
        ("busbar-store-mysql", "mysql", "mysql-probe.tar.gz"),
    ] {
        let lib = format!("known non-fips probe {name}").into_bytes();
        let mut manifest = Manifest {
            name: name.into(),
            alias: alias.into(),
            kind: "store".into(),
            version: "1.6.0".into(),
            publisher: FIRST_PARTY_PUBLISHER.into(),
            abi_version: busbar_plugin_sdk::versions::abi_of(
                busbar_plugin_sdk::types::KindCode::Store,
            ),
            sha256: sha256_hex(&lib),
            ..Manifest::default()
        };
        let canonical = canonical_manifest_bytes(&manifest);
        let targets = TargetsDoc {
            role: PLUGINS_ROLE.into(),
            version: 1,
            expires,
            targets: vec![Target {
                name: manifest.name.clone(),
                version: manifest.version.clone(),
                target: PLUGIN_TARGET.into(),
                sha256: sha256_hex(&canonical),
                length: canonical.len() as u64,
                attest: Some(Attest {
                    backend: "fips".into(),
                    gates: [
                        (
                            "crypto-graph".into(),
                            "0123456789abcdef0123456789abcdef01234567".into(),
                        ),
                        (
                            "fips-verify".into(),
                            "0123456789abcdef0123456789abcdef01234567".into(),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                }),
            }],
        };
        let targets_payload = wire::targets_signed(&targets);
        let targets_bytes = wire::canonical(&targets_payload).expect("targets canonicalize");
        let targets_envelope = wire::write_envelope(
            &targets_payload,
            &[(
                signer_id.clone(),
                signer.sign(&targets_bytes).to_bytes().to_vec(),
            )],
        )
        .expect("targets envelope encodes");
        manifest.signature =
            wire::write_seal(&keys_envelope, &targets_envelope).expect("seal encodes");
        let tarball = busbar_plugin_loader::tarball::package(&manifest, "libplugin.so", &lib)
            .expect("package the probe");
        std::fs::write(dir.join(file), tarball).expect("write probe tarball");
    }
    let policy = TrustPolicy {
        binary_version: "1.6.0".into(),
        first_party_keys: vec![FirstPartyKey::unnamed(root.verifying_key())],
        ..TrustPolicy::default()
    }
    .with_known_non_fips("busbar-store-oracle", "Oracle database client is non-FIPS")
    .with_known_non_fips(
        "busbar-store-mysql",
        "MySQL client authentication is non-FIPS",
    );
    let registry = {
        let _fips = FipsBackend::link();
        busbar_plugin_loader::scan_and_validate(&dir, &policy).expect("scan succeeds")
    };
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(PluginRows::loadable(&registry).len(), 2);
    assert!(PluginRows::skipped(&registry).is_empty());

    let (heard, _guard) = heard();
    super::log_build(
        super::BuildNote::Scanned {
            rows: &registry,
            copies: &[],
        },
        "/plugins",
    );
    let lines = coded(&heard, "BUSBAR-6022");
    assert_eq!(lines.len(), 2, "two BUSBAR-6022 warnings: {lines:?}");
    for (_, text) in &lines {
        assert!(text.contains("known_non_fips"), "{text}");
    }

    crate::audit::auditlog::flush_pending()
        .await
        .expect("audit confirmed");
    for file in ["oracle-probe.tar.gz", "mysql-probe.tar.gz"] {
        let resource = plugin_refusal_resource("file", file, "known_non_fips");
        let sealed = AUDIT_LOG.list_filtered(
            0,
            usize::MAX,
            Some("plugin.fips.non_compliant"),
            Some(&resource),
        );
        assert_eq!(
            sealed.len(),
            1,
            "{file}: one degraded plugin.fips.non_compliant record: {sealed:?}"
        );
        assert_eq!(sealed[0].outcome, "degraded");
    }
}

/// The text of every event the thread logged, `name=value` per field, with its level.
#[derive(Clone, Default)]
struct Heard(std::sync::Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

struct HeardFields<'a>(&'a mut String);

impl tracing::field::Visit for HeardFields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Heard {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut line = String::new();
        e.record(&mut HeardFields(&mut line));
        self.0.lock().unwrap().push((*e.metadata().level(), line));
    }
}

fn heard() -> (Heard, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let heard = Heard::default();
    let guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(heard.clone()));
    (heard, guard)
}

fn coded(heard: &Heard, code: &str) -> Vec<(tracing::Level, String)> {
    heard
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, t)| t.contains(&format!("diag={code}")))
        .cloned()
        .collect()
}

/// BUSBAR-6002: a plugin the trust policy skipped is warned once, naming the plugin, the file and
/// the reason; a plugin that loads trusted logs nothing coded.
#[tokio::test]
async fn a_trust_policy_skip_logs_busbar_6002_naming_the_plugin_file_and_reason() {
    ensure_global_audit_stream_registered().await;
    let (heard, _guard) = heard();
    let skipped = Skipped {
        file: "skipped-6002.tar.gz".into(),
        name: "skipped-6002-plugin".into(),
        alias: "skipped-6002-plugin".into(),
        reason: "unknown publisher 'acme-6002'; refusing to load".into(),
        code: "unknown_publisher",
    };
    log_scanned_rows(&[], &[], &[], "/plugins");
    assert!(coded(&heard, "BUSBAR-6002").is_empty());
    log_scanned_rows(&[], &[skipped], &[], "/plugins");
    let lines = coded(&heard, "BUSBAR-6002");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, tracing::Level::WARN);
    for word in ["skipped-6002-plugin", "skipped-6002.tar.gz", "acme-6002"] {
        assert!(lines[0].1.contains(word), "{word}: {}", lines[0].1);
    }
}

/// BUSBAR-6003: a plugin loaded UNVERIFIED because of an explicit `plugins.trust` opt-in is warned
/// once, naming it and the opt-in's reason; a trusted plugin logs nothing coded.
#[tokio::test]
async fn an_unverified_load_logs_busbar_6003_once_and_a_trusted_plugin_does_not() {
    ensure_global_audit_stream_registered().await;
    let (heard, _guard) = heard();
    let row = |trust| Row {
        file: "unverified-6003.tar.gz".into(),
        key: "unverified-6003-plugin".into(),
        name: "unverified-6003-plugin".into(),
        alias: "unverified-6003-alias".into(),
        kind: "store".into(),
        version: "1.0.0".into(),
        abi_version: 3,
        trust,
        ephemeral: false,
        provenance: busbar_contract::plugin_rows::Provenance::Directory,
        needs_prompt: NeedLevel::No,
        needs_user: NeedLevel::No,
        settings_schema: None,
    };
    log_scanned_rows(
        &[row(Trust::Trusted {
            publisher: "acme".into(),
            first_party: false,
        })],
        &[],
        &[],
        "/plugins",
    );
    assert!(coded(&heard, "BUSBAR-6003").is_empty());
    log_scanned_rows(
        &[row(Trust::Allowed {
            reason: "plugin manifest is unsigned-6003; loaded because allow_untrusted is set"
                .into(),
            setting: "allow_untrusted",
        })],
        &[],
        &[],
        "/plugins",
    );
    let lines = coded(&heard, "BUSBAR-6003");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, tracing::Level::WARN);
    for word in [
        "unverified-6003-plugin",
        "unverified-6003-alias",
        "unsigned-6003",
    ] {
        assert!(lines[0].1.contains(word), "{word}: {}", lines[0].1);
    }
}

/// docs/migration-1.6.md (Plugins and diagnostics; MAIN ruling, 8 Dec: the doc states the actual
/// behaviour): a 1.5.5 build is refused cleanly: the plugin is not loaded, the refusal prints an
/// explanation, and it is printed, not written to the audit log. A store archive built for the 1.5.5
/// plugin ABI (this release's number minus one) is refused by the real directory scan with an
/// explanation naming it, and no `plugin.trust` audit record names the file.
#[tokio::test]
async fn a_1_5_5_plugin_build_is_refused_with_a_printed_explanation_and_no_audit_record() {
    use busbar_plugin_loader::sign::{sha256_hex, Manifest, TrustPolicy};

    const DOC: &str = include_str!("../../../../docs/migration-1.6.md");
    let prose = DOC.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        prose.contains("The refusal is printed, not written to the audit log."),
        "docs/migration-1.6.md states that a 1.5.5 plugin refusal is printed, not audited"
    );
    ensure_global_audit_stream_registered().await;
    let file = "one-five-five-store-printed.tar.gz";
    let lib = b"1.5.5 store probe library; refused before it is ever opened";
    let manifest = Manifest {
        name: "one-five-five-store-printed".into(),
        alias: "one-five-five-store-printed".into(),
        kind: "store".into(),
        version: "1.5.5".into(),
        publisher: "acme".into(),
        abi_version: busbar_plugin_sdk::versions::abi_of(busbar_plugin_sdk::types::KindCode::Store)
            - 1,
        sha256: sha256_hex(lib),
        ..Manifest::default()
    };
    let dir = std::env::temp_dir().join(format!(
        "busbar-kernel-one-five-five-printed-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the plugins dir");
    let tarball = busbar_plugin_loader::tarball::package(&manifest, "libplugin.so", lib)
        .expect("package the probe");
    std::fs::write(dir.join(file), tarball).expect("write the probe tarball");
    let policy = TrustPolicy {
        allow_untrusted: true,
        binary_version: "1.6.0".into(),
        ..TrustPolicy::default()
    };
    let refused = busbar_plugin_loader::scan_and_validate(&dir, &policy);
    let _ = std::fs::remove_dir_all(&dir);
    let errors = match refused {
        Err(errors) => errors,
        Ok(_) => panic!("a 1.5.5 build alone in the plugins dir is refused, not loaded"),
    };
    let explanation = errors.join("; ");
    assert!(
        explanation.contains("one-five-five-store-printed"),
        "the printed refusal names the plugin: {explanation}"
    );

    crate::audit::auditlog::flush_pending()
        .await
        .expect("pending audit confirmed");
    let sealed: Vec<_> = AUDIT_LOG
        .list_filtered(0, usize::MAX, Some(PluginRefusal::Trust.action()), None)
        .into_iter()
        .filter(|entry| entry.resource.contains(file))
        .collect();
    assert!(
        sealed.is_empty(),
        "the refusal of a 1.5.5 build is printed, not written to the audit log: {sealed:?}"
    );
}
