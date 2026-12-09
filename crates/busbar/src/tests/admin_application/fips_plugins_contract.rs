// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end HTTP admin contract for FIPS full-plugin compliance callouts (`GET /api/v1/admin/info`
//! and `GET /api/v1/admin/plugins?type=store` across `fips_verified`, `known_non_fips`, and
//! `unverified` plugins).

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _, Value};

const CHILD: &str = "BUSBAR_FIPS_PLUGINS_CONTRACT_CHILD";
const WITNESS: &str = "actual root fips plugins contract completed";
const ADMIN_TOKEN: &str = "admintok";
const SIGNING_KEY: &[u8; 32] = b"fips-contract-signing-key-000001";

fn seal_fips_attested(
    root: &crate::root::loader::sign::SigningKey,
    mut manifest: crate::root::loader::sign::Manifest,
    artifact: &[u8],
    attested_gates: Option<(&str, &[&str])>,
) -> crate::root::loader::sign::Manifest {
    use crate::root::loader::release_trust::{
        wire, Attest, KeysDoc, ReleaseKey, Role, Target, TargetsDoc, PLUGINS_ROLE, PLUGIN_TARGET,
    };
    use crate::root::loader::sign::{
        canonical_manifest_bytes, sha256_hex, Signer as _, SigningKey,
    };

    let signer = SigningKey::from_bytes(&[201; 32]);
    let root_key = ReleaseKey::Ed25519(root.verifying_key());
    let signing_key = ReleaseKey::Ed25519(signer.verifying_key());
    let signer_id = wire::key_id(&signing_key);
    let expires = wire::parse_time("2100-01-01T00:00:00Z").expect("valid expiry");
    let keys = KeysDoc {
        version: 1,
        expires,
        keys: [(signer_id.clone(), signing_key)].into_iter().collect(),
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
    manifest.sha256 = sha256_hex(artifact);
    let canonical = canonical_manifest_bytes(&manifest);
    let attest = attested_gates.map(|(backend, gates)| Attest {
        backend: backend.to_string(),
        gates: gates
            .iter()
            .map(|g| {
                (
                    g.to_string(),
                    "0123456789abcdef0123456789abcdef01234567".into(),
                )
            })
            .collect(),
    });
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
            attest,
        }],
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
    let targets_payload = wire::targets_signed(&targets);
    let targets_bytes = wire::canonical(&targets_payload).expect("targets canonicalize");
    let targets_envelope = wire::write_envelope(
        &targets_payload,
        &[(signer_id, signer.sign(&targets_bytes).to_bytes().to_vec())],
    )
    .expect("targets envelope encodes");
    manifest.signature = wire::write_seal(&keys_envelope, &targets_envelope).expect("seal encodes");
    manifest
}

async fn get_json(client: &reqwest::Client, url: &str) -> Value {
    let response = client
        .get(url)
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("admin GET answers");
    let status = response.status().as_u16();
    let bytes = response.bytes().await.expect("response body");
    assert_eq!(
        status,
        200,
        "GET {url}: {}",
        String::from_utf8_lossy(&bytes)
    );
    json::parse_value(&bytes).expect("JSON response parses")
}

#[tokio::test]
async fn fips_full_plugin_tiers_and_warnings_surface_on_admin_info_and_plugins() {
    use crate::root::loader::sign::{
        sha256_hex, sign, FipsBackend, Manifest, SigningKey, FIRST_PARTY_PUBLISHER,
    };

    isolated!(CHILD, WITNESS, witness = "fips plugins");

    let (module, directory, settings) = crate::distribution::rig::actual_store("fips-contract");
    let extra_dir = directory.join("fips-catalog");
    std::fs::create_dir_all(&extra_dir).expect("create extra plugins dir");

    let store_abi = crate::root::loader::supported_abi("store").expect("store abi");
    let release_root = crate::dist_root_install::release_key();
    let acme_key = SigningKey::from_bytes(&[0x44; 32]);
    let acme_pub = hex::encode(acme_key.verifying_key().as_bytes());

    let mk = |name: &str, alias: &str, publisher: &str| Manifest {
        name: name.into(),
        alias: alias.into(),
        kind: "store".into(),
        version: "1.6.0".into(),
        publisher: publisher.into(),
        abi_version: store_abi,
        ..Manifest::default()
    };

    let write_pkg = |file: &str, m: Manifest, lib: &[u8]| {
        let pkg = crate::root::loader::tarball::package(&m, "lib.so", lib).expect("tarball packs");
        std::fs::write(extra_dir.join(file), pkg).expect("tarball writes");
    };

    let lib_fipsver = b"\x7fELF fips-verified first-party store";
    write_pkg(
        "busbar-store-fipsver.tar.gz",
        seal_fips_attested(
            &release_root,
            mk("busbar-store-fipsver", "fipsver", FIRST_PARTY_PUBLISHER),
            lib_fipsver,
            Some(("fips", &["crypto-graph", "fips-verify"])),
        ),
        lib_fipsver,
    );

    let lib_unattested = b"\x7fELF unattested first-party store";
    write_pkg(
        "busbar-store-unattested.tar.gz",
        seal_fips_attested(
            &release_root,
            mk(
                "busbar-store-unattested",
                "unattested",
                FIRST_PARTY_PUBLISHER,
            ),
            lib_unattested,
            None,
        ),
        lib_unattested,
    );

    let lib_third = b"\x7fELF third-party store";
    write_pkg(
        "acme-store-thirdparty.tar.gz",
        sign(
            &acme_key,
            mk("acme-store-thirdparty", "thirdparty", "acme"),
            lib_third,
        ),
        lib_third,
    );

    let lib_unsigned = b"\x7fELF unsigned store";
    let mut m_unsigned = mk("acme-store-unsigned", "unsigned", "stranger");
    m_unsigned.sha256 = sha256_hex(lib_unsigned);
    write_pkg("acme-store-unsigned.tar.gz", m_unsigned, lib_unsigned);

    // Known non-FIPS store even with FIPS gate attestation.
    let lib_oracle = b"\x7fELF oracle non-fips store";
    write_pkg(
        "busbar-store-oracle.tar.gz",
        seal_fips_attested(
            &release_root,
            mk("busbar-store-oracle", "oracle", FIRST_PARTY_PUBLISHER),
            lib_oracle,
            Some(("fips", &["crypto-graph", "fips-verify"])),
        ),
        lib_oracle,
    );

    let open_yaml = format!(
        "enabled: true\ndir: {:?}\ntrust:\n  allow_untrusted: true\n  fips_strict: false\n  publishers:\n    - name: acme\n      plugins: [acme-store-thirdparty]\n      keys:\n        - public_key: {acme_pub}\n          revoked: false\n",
        extra_dir.to_string_lossy()
    );
    let open_cfg: busbar_kernel::config::PluginsCfg =
        busbar_contract::yaml::from_str(&open_yaml).expect("open plugins yaml parses");
    let mut open_policy =
        crate::dist_root_install::trust_policy(&open_cfg).expect("open trust policy builds");
    open_policy.first_party_keys = vec![crate::root::loader::sign::FirstPartyKey::unnamed(
        release_root.verifying_key(),
    )];
    let open_registry = {
        let _fips = FipsBackend::link();
        crate::root::loader::scan_and_validate(&extra_dir, &open_policy)
            .expect("scan_and_validate succeeds")
    };
    assert_eq!(open_registry.loadable().len(), 5);
    assert!(open_registry.skipped().is_empty());

    let boot_plugins = crate::root::test_plugins::trusted_config(&directory);
    let boot_plugins_doc = crate::root::test_plugins::trusted_config_document(&directory);
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode(SIGNING_KEY)).expect("write signing key");
    std::fs::write(&operator_token, ADMIN_TOKEN).expect("write operator token");
    let operator = crate::distribution::rig::native_admin::bind_operator(&boot_plugins);

    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
        "store": { "module": module.as_str(), "settings": settings },
        "advanced": {},
        "identity-providers": {},
    });
    document["plugins"] = boot_plugins_doc;
    document["identity-providers"][operator] = json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });

    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    let text = json::to_string(&document).expect("serialize document");
    std::fs::write(&config_path, &text).expect("write config");
    std::fs::write(&providers_path, b"{}").expect("write providers");

    let registry_for_app = std::sync::Arc::new(open_registry);
    let extra_for_app = extra_dir.clone();
    let cfg_for_app = open_cfg.clone();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            busbar_contract::yaml::from_str::<Value>(&text).expect("parse operator config"),
            boot_plugins,
        )
        .config_paths(Some(config_path), Some(providers_path))
        .edit_routes(move |app| {
            app.plugins_dir = extra_for_app;
            app.plugins_cfg = cfg_for_app;
            app.plugin_registry = registry_for_app;
            app.plugin_admission = Some(&crate::root::admission::ADMISSION);
        }),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, handle, _kept) = served.into_parts();

    let client = reqwest::Client::new();
    let info = get_json(&client, &format!("http://{addr}/api/v1/admin/info")).await;
    let warnings = info["warnings"]
        .as_array()
        .expect("/info has warnings array");
    let fips_warnings: Vec<String> = warnings
        .iter()
        .filter(|w| w["code"].as_str() == Some("non_fips_plugin_loaded"))
        .map(|w| w["message"].as_str().unwrap_or("").to_owned())
        .collect();
    assert_eq!(
        fips_warnings.len(),
        4,
        "4 non-compliant plugins surfaced in /info.warnings: {fips_warnings:?}"
    );
    let joined = fips_warnings.join("\n");
    for expected in [
        "busbar-store-unattested",
        "acme-store-thirdparty",
        "acme-store-unsigned",
        "busbar-store-oracle",
    ] {
        assert!(joined.contains(expected), "{expected} missing in {joined}");
    }
    assert!(
        !joined.contains("busbar-store-fipsver"),
        "fips_verified plugin must not warn: {joined}"
    );

    let catalog = get_json(
        &client,
        &format!("http://{addr}/api/v1/admin/plugins?type=store"),
    )
    .await;
    let items = catalog["items"]
        .as_array()
        .expect("/plugins returns items array");
    let find_item = |name: &str| {
        items
            .iter()
            .find(|r| r["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("{name} missing from /plugins: {catalog}"))
    };

    let fv = find_item("busbar-store-fipsver");
    assert_eq!(fv["fips"]["status"].as_str(), Some("fips_verified"), "{fv}");
    assert_eq!(fv["fips"]["compliant"].as_bool(), Some(true), "{fv}");
    assert!(fv["fips"]["notice"].is_null(), "{fv}");

    let or = find_item("busbar-store-oracle");
    assert_eq!(
        or["fips"]["status"].as_str(),
        Some("known_non_fips"),
        "{or}"
    );
    assert_eq!(or["fips"]["compliant"].as_bool(), Some(false), "{or}");
    assert!(
        or["fips"]["notice"].as_str().is_some_and(|n| !n.is_empty()),
        "{or}"
    );

    for unverified in [
        "busbar-store-unattested",
        "acme-store-thirdparty",
        "acme-store-unsigned",
    ] {
        let row = find_item(unverified);
        assert_eq!(row["fips"]["status"].as_str(), Some("unverified"), "{row}");
        assert_eq!(row["fips"]["compliant"].as_bool(), Some(false), "{row}");
        assert!(
            row["fips"]["notice"]
                .as_str()
                .is_some_and(|n| !n.is_empty()),
            "{row}"
        );
    }

    handle.abort();
    let _ = std::fs::remove_dir_all(&directory);
    println!("{WITNESS}");
}
