// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

async fn isolated_card_case(name: &str) -> bool {
    const CHILD: &str = "BUSBAR_NATIVE_CARD_FIXTURE_CHILD";
    let module = module_path!().split_once("::").unwrap().1;
    let test = format!("{module}::{name}");
    let witness = format!("native card fixture entered: {test}");
    if std::env::var(CHILD).ok().as_deref() == Some(test.as_str()) {
        println!("{witness}");
        return true;
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture"])
            .env(CHILD, &test)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("the isolated native fixture timed out")
    .expect("the isolated native fixture starts");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains(&witness),
        "{stdout}\n{stderr}"
    );
    false
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-root-fetch-{tag}-{}-{}",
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
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn a_pin_cached_fetch_never_downloads() {
    let dir = scratch("cached");
    let body = b"cached-blob-bytes";
    std::fs::write(dir.join("cached-blob.dat"), body).unwrap();
    let target = FetchTarget {
        url: "https://plugin.invalid/cached-blob.dat".into(),
        sha256: Some(super::super::loader::sign::sha256_hex(body)),
        filename: "cached-blob.dat".into(),
    };
    let never = |url: &str| -> Result<Vec<u8>, String> { panic!("downloaded {url}") };
    let spec = super::super::loader::FetchSpec {
        url: target.url.clone(),
        sha256: target.sha256.clone(),
        filename: target.filename.clone(),
    };
    let got = super::super::loader::fetch_plugins(&dir, &[spec], true, &never)
        .expect("the cached pin fetches");
    assert_eq!(
        got,
        vec![super::super::loader::FetchOutcome::Cached {
            filename: "cached-blob.dat".into()
        }]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_roots_fetch_refuses_a_metadata_host_through_the_kernels_guard() {
    let dir = scratch("ssrf");
    let target = FetchTarget {
        url: "https://169.254.169.254/latest/plugin.tar.gz".into(),
        sha256: None,
        filename: "plugin.tar.gz".into(),
    };
    let guard = crate::root::plugin_fetch::downloader(&[]);
    let via_root = plugins_fetch(&dir, std::slice::from_ref(&target), true, &[]).unwrap_err();
    let spec = super::super::loader::FetchSpec {
        url: target.url.clone(),
        sha256: None,
        filename: target.filename.clone(),
    };
    let direct = super::super::loader::fetch_plugins(&dir, &[spec], true, &guard).unwrap_err();
    assert_eq!(via_root, direct);
    assert!(
        via_root[0].contains("blocked cloud-metadata host"),
        "{via_root:?}"
    );
    assert!(!dir.join("plugin.tar.gz").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// RED (F-013): THE OPERATOR SEES WHY A CREDENTIALED plugins.fetch URL IS REFUSED, and never its
/// password.
#[test]
fn the_roots_fetch_names_a_userinfo_refusal_and_never_shows_the_password() {
    let dir = scratch("userinfo");
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let spec = super::super::loader::FetchSpec {
        // https: a plaintext URL is refused first by the https-only rule, before the userinfo
        // check this proves is reached.
        url: format!("https://fetcher:pw-H10-s3cr3t@127.0.0.1:{port}/a.tar.gz"),
        sha256: None,
        filename: "a.tar.gz".into(),
    };
    let errors = super::super::loader::fetch_plugins(
        &dir,
        &[spec],
        true,
        &crate::root::plugin_fetch::downloader(&[]),
    )
    .unwrap_err();
    assert!(
        errors[0].contains(
            "busbar refused it before connecting: the URL carries userinfo; busbar never sends \
             credentials embedded in a URL"
        ),
        "{errors:?}"
    );
    assert!(!errors[0].contains("pw-H10-s3cr3t"), "{errors:?}");
    assert!(!dir.join("a.tar.gz").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn to_policy_floor_distinguishes_automatic_from_explicit_downgrade() {
    use crate::root::loader::sign::{evaluate, Manifest, SigningKey, Verdict};
    // A first-party artifact carries a release seal rooted at the embedded key: the verifier refuses
    // a bare manifest signature from the reserved publisher.
    use busbar_plugin_loader::sign::seal_test_artifact;

    let release = SigningKey::from_bytes(&[7u8; 32]);
    let artifact = b"\x7fELF old first-party build";
    let old = seal_test_artifact(
        &release,
        Manifest {
            name: "busbar-store-kv-plugin".into(),
            alias: "kv".into(),
            kind: "store".into(),
            version: "0.9.0".into(),
            publisher: crate::root::loader::sign::FIRST_PARTY_PUBLISHER.into(),
            abi_version: crate::root::loader::supported_abi("store").unwrap(),
            sha256: String::new(),
            signature: String::new(),
            description: String::new(),
            homepage: String::new(),
            license: String::new(),
            needs: Default::default(),
            settings_schema: None,
            schema_derived: false,
            host: None,
            declares: Default::default(),
            statement: None,
            former_names: Vec::new(),
        },
        artifact,
    );

    let cfg = PluginsCfg {
        enabled: true,
        ..Default::default()
    };
    let mut automatic = trust_policy(&cfg, env!("CARGO_PKG_VERSION")).expect("automatic policy");
    automatic.first_party_key = Some(release.verifying_key());

    assert!(
        matches!(
            evaluate(artifact, &old, &automatic).unwrap(),
            Verdict::Trusted {
                first_party: true,
                ..
            }
        ),
        "default policy must load a verified first-party artifact on its own version line"
    );

    let mut explicit = trust_policy(&cfg, env!("CARGO_PKG_VERSION")).expect("explicit policy");
    explicit
        .first_party_floors
        .insert("busbar-store-kv-plugin".to_string(), "0.9.0".to_string());
    explicit.first_party_key = Some(release.verifying_key());
    assert!(
        matches!(
            evaluate(artifact, &old, &explicit).unwrap(),
            Verdict::Trusted {
                first_party: true,
                ..
            }
        ),
        "an explicit rollback floor admits the prior first-party artifact"
    );

    let older = seal_test_artifact(
        &release,
        Manifest {
            name: "busbar-store-kv-plugin".into(),
            alias: "kv".into(),
            kind: "store".into(),
            version: "0.8.0".into(),
            publisher: crate::root::loader::sign::FIRST_PARTY_PUBLISHER.into(),
            abi_version: crate::root::loader::supported_abi("store").unwrap(),
            sha256: String::new(),
            signature: String::new(),
            description: String::new(),
            homepage: String::new(),
            license: String::new(),
            needs: Default::default(),
            settings_schema: None,
            schema_derived: false,
            host: None,
            declares: Default::default(),
            statement: None,
            former_names: Vec::new(),
        },
        artifact,
    );
    assert!(
        evaluate(artifact, &older, &explicit).is_err(),
        "an artifact below the pinned rollback target is still refused"
    );
}

#[test]
fn to_policy_honors_runtime_first_party_floor_override() {
    let mut cfg = PluginsCfg {
        enabled: true,
        ..Default::default()
    };

    let auto = trust_policy(&cfg, env!("CARGO_PKG_VERSION")).expect("policy");
    assert_eq!(auto.binary_version, env!("CARGO_PKG_VERSION"));
    assert!(auto.first_party_floors.is_empty());

    cfg.first_party_floors
        .insert("acme-hook".to_string(), "0.9.0".to_string());
    let pinned = trust_policy(&cfg, env!("CARGO_PKG_VERSION")).expect("policy");
    assert_eq!(pinned.binary_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        pinned
            .first_party_floors
            .get("acme-hook")
            .map(String::as_str),
        Some("0.9.0")
    );
}

#[test]
fn to_policy_still_returns_ok_for_a_malformed_floor() {
    let mut cfg = PluginsCfg {
        enabled: true,
        ..Default::default()
    };
    cfg.min_versions
        .insert("p".to_string(), "v1.6.0".to_string());
    assert!(
        trust_policy(&cfg, env!("CARGO_PKG_VERSION")).is_ok(),
        "a malformed floor must not fail the boot — it is refused at the comparator instead"
    );
}

use std::sync::Arc;

use busbar_contract::conn::codes::DIRECTION_INBOUND;
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::rendering::{ReadBlob, ReadNeed};

fn listening_plane(target_from: &str) -> Candidate {
    Candidate {
        kind: KindCode::Plane,
        name: "p1".into(),
        version: "1.0.0".into(),
        aliases: Vec::new(),
        sugar: Vec::new(),
        verbs: vec!["agents".into()],
        selecting: Vec::new(),
        schemes: Vec::new(),
        needs: vec![ReadNeed {
            direction: DIRECTION_INBOUND,
            egress_class: 0,
            transport: "scheme-a".into(),
            auth: String::new(),
            target_from: target_from.into(),
            trust_from: String::new(),
            details: ReadBlob {
                fmt: 0,
                flags: 0,
                bytes: Vec::new(),
            },
            timeout_ms: 0,
            keep_mode: busbar_contract::conn::codes::KEEP_NAMED,
            keep_response_headers: Vec::new(),
            deny_response_headers: Vec::new(),
        }],
        stated: Vec::new(),
        origin: Origin::Dropped {
            file: "p1.tar.gz".into(),
            bytes: Arc::new(Vec::new()),
        },
        disk: false,
        orders: true,
    }
}

#[test]
fn a_selected_plane_inbound_need_keeps_its_consumer_and_physical_bind() {
    let doc: serde_json::Value =
        serde_json::from_str(r#"{"agents": {"ingress": {"listen": "127.0.0.1:8081"}}}"#).unwrap();
    let candidates = vec![listening_plane("ingress")];
    let selected = select(&Uses::of(&doc), &candidates);
    let plan = listener_needs(&doc, &candidates, &selected, Vec::new()).unwrap();
    assert_eq!(plan.binds[0].listen.to_string(), "127.0.0.1:8081");
    assert_eq!(plan.needs[0].instance, "p1");
    assert_eq!(plan.needs[0].at, "agents.ingress");
    let unused: serde_json::Value = serde_json::from_str(r#"{}"#).unwrap();
    assert!(stages(&unused, vec![listening_plane("ingress")], Vec::new()).is_ok());
}

#[test]
fn a_plane_ingress_block_that_binds_nothing_is_refused() {
    let doc = serde_json::json!({"agents": {"ingress": {"listen": "127.0.0.1:8081"}}});
    let mut silent = listening_plane("ingress");
    silent.needs.clear();
    let other_key = listening_plane("listen");
    for candidate in [silent, other_key] {
        let candidates = vec![candidate];
        let selected = select(&Uses::of(&doc), &candidates);
        let refused = listener_needs(&doc, &candidates, &selected, Vec::new())
            .expect_err("a listener that never opens must be refused");
        assert!(
            refused.contains("agents.ingress: names a listener that never opens"),
            "{refused}"
        );
    }
}
#[test]
fn a_root_listen_selector_preserves_effective_tls_and_does_not_shadow_relative_settings() {
    let doc = serde_json::json!({"tls": {"cert": {"module":"source","settings":{"id":"cert"}}, "key": {"module":"source","settings":{"id":"key"}}}, "agents": {}});
    let roots = root_binds(
        &doc,
        &RootListens {
            listen: "127.0.0.1:8080",
            admin_listen: "127.0.0.1:8081",
        },
    )
    .unwrap();
    let candidates = vec![listening_plane("listen")];
    let selected = select(&Uses::of(&doc), &candidates);
    let plan = listener_needs(&doc, &candidates, &selected, roots.clone()).unwrap();
    assert_eq!(plan.binds, roots);
    assert_eq!(plan.needs[0].at, "listen");
    let relative =
        serde_json::json!({"agents": {"listen": {"listen": "127.0.0.1:8090", "max_conns": 7}}});
    let plan = listener_needs(&relative, &candidates, &selected, roots.clone()).unwrap();
    assert_eq!(plan.binds.last().unwrap().listen.port(), 8090);
    assert_eq!(plan.binds.last().unwrap().max_conns, 7);
    assert_eq!(plan.needs[0].at, "agents.listen");
    for malformed in [
        serde_json::Value::Null,
        serde_json::json!({}),
        serde_json::json!("127.0.0.1:8090"),
    ] {
        let doc = serde_json::json!({"agents": {"listen": malformed}});
        assert!(
            listener_needs(&doc, &candidates, &selected, roots.clone()).is_err(),
            "a present malformed relative bind must not attach to root"
        );
    }
    let missing = vec![listening_plane("")];
    assert!(listener_needs(&doc, &missing, &selected, roots).is_err());
}

#[test]
fn two_instances_of_one_module_can_share_root_and_own_a_distinct_bind() {
    let mut candidate = listening_plane("listen");
    candidate.kind = KindCode::Export;
    let doc = serde_json::json!({"export": {
        "shared": {"module": "p1", "settings": {}},
        "private": {"module": "p1", "settings": {"listen": {"listen": "127.0.0.1:8090"}}}
    }});
    let candidates = vec![candidate];
    let selected = select(&Uses::of(&doc), &candidates);
    let roots = root_binds(
        &doc,
        &RootListens {
            listen: "127.0.0.1:8080",
            admin_listen: "127.0.0.1:8081",
        },
    )
    .unwrap();
    let plan = listener_needs(&doc, &candidates, &selected, roots).unwrap();
    assert_eq!(
        plan.needs
            .iter()
            .find(|n| n.instance == "shared")
            .unwrap()
            .at,
        "listen"
    );
    assert_eq!(
        plan.needs
            .iter()
            .find(|n| n.instance == "private")
            .unwrap()
            .at,
        "export.private.settings.listen"
    );
    assert_eq!(plan.binds.last().unwrap().listen.port(), 8090);
}

#[test]
fn plane_ingress_inherits_data_listener_or_selects_an_explicit_socket() {
    let candidates = vec![listening_plane("ingress")];
    let doc = serde_json::json!({"agents": {}});
    let selected = select(&Uses::of(&doc), &candidates);
    let roots = root_binds(
        &doc,
        &RootListens {
            listen: "127.0.0.1:8080",
            admin_listen: "127.0.0.1:8081",
        },
    )
    .unwrap();
    let inherited = listener_needs(&doc, &candidates, &selected, roots.clone()).unwrap();
    assert_eq!(inherited.binds, roots);
    assert_eq!(inherited.needs[0].at, "listen");
    let separate = serde_json::json!({"agents": {"ingress": {"listen": "127.0.0.1:8082"}}});
    let plan = listener_needs(&separate, &candidates, &selected, roots.clone()).unwrap();
    assert_eq!(plan.needs[0].at, "agents.ingress");
    assert_eq!(plan.binds.last().unwrap().listen.port(), 8082);
    for invalid in [
        serde_json::Value::Null,
        serde_json::json!({}),
        serde_json::json!("127.0.0.1:8082"),
    ] {
        let doc = serde_json::json!({"agents": {"ingress": invalid}});
        assert!(listener_needs(&doc, &candidates, &selected, roots.clone()).is_err());
    }
}

#[test]
fn explicit_same_address_needs_share_compatible_physical_policy() {
    let mut candidate = listening_plane("ingress");
    candidate.kind = KindCode::Export;
    let candidates = vec![candidate];
    let mut doc = serde_json::json!({"tls": {"cert": {"module":"source","settings":{"id":"cert"}}, "key": {"module":"source","settings":{"id":"key"}}}, "export": {
        "first": {"module": "p1", "settings": {"ingress": {"listen": "127.0.0.1:8080"}}},
        "second": {"module": "p1", "settings": {"ingress": {"listen": "127.0.0.1:8080"}}}
    }});
    let roots = root_binds(
        &doc,
        &RootListens {
            listen: "127.0.0.1:8080",
            admin_listen: "127.0.0.1:8081",
        },
    )
    .unwrap();
    let selected = select(&Uses::of(&doc), &candidates);
    let plan = listener_needs(&doc, &candidates, &selected, roots.clone()).unwrap();
    assert_eq!(plan.binds, roots);
    assert_eq!(plan.needs.len(), 2);
    assert!(plan.needs.iter().all(|need| need.at == "listen"));
    doc["export"]["second"]["settings"]["ingress"]["tls"] = serde_json::Value::Null;
    assert!(
        listener_needs(&doc, &candidates, &selected, roots.clone()).is_err(),
        "explicit clear TLS cannot downgrade an encrypted physical listener"
    );
    doc["export"]["second"]["settings"]["ingress"] = serde_json::json!({"listen": "0.0.0.0:8080"});
    assert!(
        listener_needs(&doc, &candidates, &selected, roots.clone()).is_err(),
        "overlapping wildcard binds are not identical physical listeners"
    );
    doc["export"]["second"]["settings"]["ingress"] =
        serde_json::json!({"listen": "127.0.0.1:8081"});
    assert!(
        listener_needs(&doc, &candidates, &selected, roots.clone()).is_err(),
        "a data SERVE need cannot attach to admin"
    );
    doc["export"]["first"]["settings"]["ingress"] =
        serde_json::json!({"listen": "127.0.0.1:8090", "max_conns": 7});
    doc["export"]["second"]["settings"]["ingress"] =
        serde_json::json!({"listen": "127.0.0.1:8090"});
    assert!(listener_needs(&doc, &candidates, &selected, roots.clone()).is_err());
    let mut reversed = selected.clone();
    reversed.reverse();
    assert!(
        listener_needs(&doc, &candidates, &reversed, roots).is_err(),
        "new private physical policy cannot depend on instance iteration order"
    );
}

#[test]
fn red_the_roots_listeners_head_the_one_list_of_listeners() {
    let doc: serde_json::Value = serde_json::from_str(
        r#"{"listen": "0.0.0.0:8080", "tls": {"cert": {"module":"source","settings":{"id":"c"}}, "key": {"module":"source","settings":{"id":"k"}}}}"#,
    )
    .unwrap();
    let root = root_binds(
        &doc,
        &RootListens {
            listen: "0.0.0.0:8080",
            admin_listen: "127.0.0.1:8081",
        },
    )
    .unwrap();
    let got = stages(&doc, Vec::new(), root)
        .map(|s| s.inbound)
        .ok()
        .unwrap();
    let seen: Vec<(String, String, bool, u64)> = got
        .iter()
        .map(|b| {
            assert_eq!(b.owner, BindOwner::Root);
            (
                b.listen_setting(),
                b.listen.to_string(),
                b.tls.is_some(),
                b.max_conns,
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (
                "listen".to_string(),
                "0.0.0.0:8080".to_string(),
                true,
                u64::MAX
            ),
            (
                "admin_listen".to_string(),
                "127.0.0.1:8081".to_string(),
                false,
                u64::MAX
            ),
        ]
    );
    let report = stages(&doc, Vec::new(), got).ok().unwrap().lines();
    assert!(report.iter().all(|l| !l.contains("listens:")), "{report:?}");
}

const HARNESS_KEY_VAR: &str = "BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY";

fn first_party_signed_by(
    key: &crate::root::loader::sign::SigningKey,
    artifact: &[u8],
) -> crate::root::loader::sign::Manifest {
    use crate::root::loader::sign::{seal_test_artifact, Manifest, FIRST_PARTY_PUBLISHER};
    seal_test_artifact(
        key,
        Manifest {
            name: "busbar-harness-seam-plugin".into(),
            alias: "harness-seam".into(),
            kind: "store".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            publisher: FIRST_PARTY_PUBLISHER.into(),
            abi_version: crate::root::loader::supported_abi("store").unwrap(),
            ..Default::default()
        },
        artifact,
    )
}

#[cfg(not(feature = "test-harness"))]
#[test]
fn a_build_without_test_harness_ignores_the_harness_key_and_refuses_a_test_signed_first_party_plugin(
) {
    use crate::root::loader::sign::{embedded_release_pubkey, evaluate, SigningKey};
    let test_key = SigningKey::from_bytes(&[0x5a; 32]);
    let artifact = b"\x7fELF harness seam red arm";
    let signed = first_party_signed_by(&test_key, artifact);
    let mut unsigned = signed.clone();
    unsigned.signature.clear();

    std::env::set_var(
        HARNESS_KEY_VAR,
        hex::encode(test_key.verifying_key().as_bytes()),
    );
    let policy = trust_policy(&PluginsCfg::default(), env!("CARGO_PKG_VERSION"));
    std::env::remove_var(HARNESS_KEY_VAR);
    let policy = policy.expect("the default trust resolves");

    assert_eq!(
        policy.first_party_key,
        embedded_release_pubkey(),
        "a build without test-harness must keep the embedded release key as its only first-party key"
    );
    assert!(
        evaluate(artifact, &signed, &policy).is_err(),
        "a plugin signed first-party by a test key must be refused without test-harness"
    );
    assert!(
        evaluate(artifact, &unsigned, &policy).is_err(),
        "an unsigned first-party plugin must be refused under the default trust"
    );
}

#[cfg(feature = "test-harness")]
#[test]
fn a_test_harness_build_takes_its_first_party_key_from_the_harness_variable() {
    use crate::root::loader::sign::{evaluate, SigningKey, Verdict};
    let test_key = SigningKey::from_bytes(&[0x5a; 32]);
    let hex_key = hex::encode(test_key.verifying_key().as_bytes());
    assert_eq!(HARNESS_FIRST_PARTY_KEY_ENV, HARNESS_KEY_VAR);
    assert_eq!(
        harness_first_party_key(Some(&hex_key)).expect("a well-formed key"),
        Some(test_key.verifying_key())
    );
    assert_eq!(harness_first_party_key(None).unwrap(), None);
    assert_eq!(harness_first_party_key(Some("  ")).unwrap(), None);
    assert!(harness_first_party_key(Some("not-a-key")).is_err());

    let artifact = b"\x7fELF harness seam green arm";
    let policy = crate::root::loader::sign::TrustPolicy {
        first_party_key: harness_first_party_key(Some(&hex_key)).unwrap(),
        ..Default::default()
    };
    assert!(matches!(
        evaluate(
            artifact,
            &first_party_signed_by(&test_key, artifact),
            &policy
        ),
        Ok(Verdict::Trusted {
            first_party: true,
            ..
        })
    ));
}

async fn the_admin_catalog_row_for_a_harness_signed_plugin(
    tag: &str,
) -> (serde_json::Value, serde_json::Value) {
    use crate::root::loader::sign::SigningKey;
    let test_key = SigningKey::from_bytes(&[0x6b; 32]);
    let artifact = b"\x7fELF admin catalog under the root's trust";
    let manifest = first_party_signed_by(&test_key, artifact);
    let dir = scratch(tag);
    std::fs::write(
        dir.join("harness-seam.tar.gz"),
        crate::root::loader::tarball::package(&manifest, "lib.so", artifact).expect("it packs"),
    )
    .expect("the tarball is written");
    crate::dist_root_install::install();
    let module = crate::root::test_plugins::linked_store_module();
    let settings: serde_json::Value = serde_json::from_str(
        &std::env::var("BUSBAR_GOVERNANCE_TEST_STORE_SETTINGS").unwrap_or_else(|_| "{}".into()),
    )
    .unwrap();
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let serving = crate::distribution::rig::native_admin::AdminServing::new(
        serde_json::json!({
            "providers": {}, "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": {"module": module, "settings": settings},
            "advanced": {}
        }),
        Default::default(),
    )
    .without_overlay()
    .edit({
        let dir = dir.clone();
        move |app| {
            app.plugins_dir = dir;
            app.plugin_admission = Some(&crate::root::admission::ADMISSION);
        }
    });
    // Serve through the native listener: it opens the configured operator instance,
    // installs its admin chain and carries the request's physical admission.
    let served = crate::distribution::rig::native_admin::serve(serving).await;
    std::env::set_var(
        HARNESS_KEY_VAR,
        hex::encode(test_key.verifying_key().as_bytes()),
    );
    let response = reqwest::Client::new()
        .get(format!(
            "http://{}/api/v1/admin/plugins?type=store",
            served.addr
        ))
        .bearer_auth(busbar_kernel::test_hooks::operator::TOKEN)
        .send()
        .await;
    std::env::remove_var(HARNESS_KEY_VAR);
    let response = response.expect("the admin surface answers");
    assert_eq!(response.status().as_u16(), 200);
    let bytes = response.bytes().await.expect("the body");
    served.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
    let page: serde_json::Value = serde_json::from_slice(&bytes).expect("a JSON page");
    let row = page["items"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|r| r.to_string().contains("harness-seam.tar.gz"))
        })
        .unwrap_or_else(|| panic!("the dropped plugin is listed: {page}"))
        .clone();
    (row["valid"].clone(), row["trust"].clone())
}

#[cfg(feature = "test-harness")]
#[tokio::test]
async fn a_test_harness_admin_catalog_reads_a_harness_signed_plugin_as_valid() {
    if !isolated_card_case("a_test_harness_admin_catalog_reads_a_harness_signed_plugin_as_valid")
        .await
    {
        return;
    }
    let (valid, trust) =
        the_admin_catalog_row_for_a_harness_signed_plugin("admin-trust-green").await;
    assert_eq!(valid, serde_json::json!(true), "trust: {trust}");
    assert_eq!(
        trust["verdict"],
        serde_json::json!("trusted"),
        "trust: {trust}"
    );
}

#[cfg(not(feature = "test-harness"))]
#[tokio::test]
async fn an_admin_catalog_without_test_harness_refuses_a_harness_signed_plugin() {
    if !isolated_card_case("an_admin_catalog_without_test_harness_refuses_a_harness_signed_plugin")
        .await
    {
        return;
    }
    let (valid, trust) = the_admin_catalog_row_for_a_harness_signed_plugin("admin-trust-red").await;
    assert_eq!(valid, serde_json::json!(false), "trust: {trust}");
    assert_eq!(
        trust["verdict"],
        serde_json::json!("rejected"),
        "trust: {trust}"
    );
}

fn features_reached(manifest: &str, root: &str) -> std::collections::BTreeSet<String> {
    let mut table = std::collections::BTreeMap::<String, Vec<String>>::new();
    let mut in_features = false;
    let mut pending: Option<(String, String)> = None;
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if let Some((name, mut body)) = pending.take() {
            body.push_str(line);
            match body.contains(']') {
                true => {
                    table.insert(name, entries(&body));
                }
                false => pending = Some((name, body)),
            }
            continue;
        }
        if line.starts_with('[') {
            in_features = line == "[features]";
            continue;
        }
        let Some((name, body)) = line.split_once('=').filter(|_| in_features) else {
            continue;
        };
        let (name, body) = (
            name.trim().trim_matches('"').to_string(),
            body.trim().to_string(),
        );
        match body.contains(']') {
            true => {
                table.insert(name, entries(&body));
            }
            false => pending = Some((name, body)),
        }
    }
    fn entries(body: &str) -> Vec<String> {
        body.trim_matches(|c| c == '[' || c == ']' || c == ' ')
            .split(',')
            .map(|e| e.trim().trim_matches('"').to_string())
            .filter(|e| !e.is_empty())
            .collect()
    }
    let mut reached = std::collections::BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(f) = stack.pop() {
        if f.contains(':') || f.contains('/') || !reached.insert(f.clone()) {
            continue;
        }
        stack.extend(table.get(&f).cloned().unwrap_or_default());
    }
    reached
}

#[test]
fn the_release_feature_set_excludes_test_harness() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(dir.join("Cargo.toml")).expect("read busbar's manifest");
    let default = features_reached(&manifest, "default");
    assert!(
        !default.contains("test-harness"),
        "the default feature set must not reach test-harness: {default:?}"
    );
    let planted = "[features]\ndefault = [\"a\"]\na = [\n  \"dep:x\",\n  \"test-harness\",\n]\ntest-harness = []\n";
    assert!(features_reached(planted, "default").contains("test-harness"));

    let root = dir.join("../..");
    // RELBIN: one release recipe. The shipped bytes are built by the shared release tooling (busbar-release
    // build: dist/default); the engine's own second recipe, scripts/release-build.sh, is gone and must not come back.
    assert!(
        !root.join("scripts/release-build.sh").exists(),
        "scripts/release-build.sh is a second release recipe beside busbar-release build"
    );
}

pub(super) fn constructor_child(validate: bool) -> ! {
    crate::root::boot::install_native_load_guard().unwrap();
    crate::register_protocols();
    crate::register_root();
    crate::register_diagnostics();
    if validate {
        crate::root::exit::exit(crate::validate_command());
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(crate::run(crate::ControlWork::new(), None));
    panic!("the start fixture must be refused before it serves");
}

/// PROOF-093-G:20 (LEDGER S-R1). A swapped, unpinned, below-floor or untrusted store archive is refused before any
/// code of its image runs, at a real process start under the engine's own native load guard: the fixture is a
/// native-stamped store image whose C constructor writes a marker when the image is loaded. It exports no plugin
/// door, so even the matching archive is refused, but only after `dlopen` ran its constructor: the positive control
/// that the marker is reachable.
#[cfg(target_os = "linux")]
#[test]
fn bootstrap_archive_pins_refuse_before_native_constructors() {
    use crate::root::loader::sign::{sha256_hex, sign, Manifest, SigningKey};
    const CHILD: &str = "BUSBAR_BOOTSTRAP_ARCHIVE_CHILD";
    const MARKER: &str = "BUSBAR_BOOTSTRAP_CTOR_MARKER";
    const NAME: &str = "busbar-store-bootstrap-constructor";
    const ALIAS: &str = "constructor-store";
    const PUBLISHER: &str = "constructor-publisher";
    if std::env::var_os(CHILD).is_some() {
        constructor_child(false);
    }
    let dir = scratch("bootstrap-constructor");
    // The constructor fixture at `version`: its native stamp and a constructor writing `$MARKER`.
    let image = |version: &str| -> Vec<u8> {
        let stamp = busbar_plugin_sdk::stamp::emit(&busbar_plugin_sdk::stamp::Spec {
            kind: busbar_plugin_sdk::types::KindCode::Store,
            kind_abi: busbar_plugin_sdk::versions::STORE,
            kind_minor: busbar_plugin_sdk::versions::STORE_MINOR,
            layout: busbar_plugin_sdk::kinds::store::store::FP,
            out_of_process: false,
            engine_min: None,
            engine_max: None,
            name: NAME,
            version,
            build_id: None,
            crypto: "host",
        })
        .0;
        let bytes: Vec<String> = stamp.iter().map(|b| format!("0x{b:02x}")).collect();
        let source = dir.join(format!("constructor-{version}.c"));
        let library = dir.join(format!("constructor-{version}.so"));
        std::fs::write(
            &source,
            format!(
                r#"#include <stdio.h>
#include <stdlib.h>
const unsigned char busbar_constructor_stamp[{len}] __attribute__((used, aligned(8))) = {{ {bytes} }};
__attribute__((constructor)) static void mark_loaded(void) {{
    const char *path = getenv("{MARKER}");
    if (path) {{ FILE *out = fopen(path, "wb"); if (out) {{ fputs("loaded", out); fclose(out); }} }}
}}
"#,
                len = stamp.len(),
                bytes = bytes.join(", "),
            ),
        )
        .unwrap();
        let compiled = std::process::Command::new("cc")
            .args(["-shared", "-fPIC"])
            .arg(&source)
            .arg("-o")
            .arg(&library)
            .output()
            .expect("run the C compiler");
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        std::fs::read(library).unwrap()
    };
    let archive = |key: &SigningKey, version: &str, lib: &[u8]| -> Vec<u8> {
        let manifest = sign(
            key,
            Manifest {
                name: NAME.into(),
                alias: ALIAS.into(),
                former_names: vec![ALIAS.into()],
                kind: "store".into(),
                version: version.into(),
                publisher: PUBLISHER.into(),
                abi_version: crate::root::loader::supported_abi("store").unwrap(),
                ..Default::default()
            },
            lib,
        );
        crate::root::loader::tarball::package(&manifest, "lib.so", lib).unwrap()
    };
    let key = SigningKey::from_bytes(&[0x35; 32]);
    let stranger = SigningKey::from_bytes(&[0x36; 32]);
    let older = archive(&key, "1.0.0", &image("1.0.0"));
    let newer = archive(&key, "1.1.0", &image("1.1.0"));
    let older_hash = sha256_hex(&older);
    let newer_hash = sha256_hex(&newer);
    let plugins = dir.join("plugins");
    std::fs::create_dir_all(&plugins).unwrap();
    std::fs::write(plugins.join("store.tar.gz"), &older).unwrap();
    let config = dir.join("config.yaml");
    let providers = dir.join("providers.yaml");
    std::fs::write(&providers, "{}\n").unwrap();
    for (tag, pin, minimum, trusted, constructor) in [
        ("swapped", Some(newer_hash.as_str()), "1.0.0", &key, false),
        ("unpinned", None, "1.0.0", &key, false),
        (
            "below-floor",
            Some(older_hash.as_str()),
            "1.1.0",
            &key,
            false,
        ),
        (
            "untrusted",
            Some(older_hash.as_str()),
            "1.0.0",
            &stranger,
            false,
        ),
        ("matching", Some(older_hash.as_str()), "1.0.0", &key, true),
    ] {
        let marker = dir.join(format!("{tag}.marker"));
        let fetch: Vec<_> = pin
            .into_iter()
            .map(|pin| {
                serde_json::json!({"url": "https://distribution-fixtures.example/store.tar.gz", "sha256": pin})
            })
            .collect();
        let document = serde_json::json!({
            "providers": {}, "store": {"module": ALIAS, "settings": {}},
            "listen": "127.0.0.1:0", "admin_listen": "127.0.0.1:0",
            "plugins": {
                "enabled": true, "dir": plugins,
                "trust": {"publishers": [{
                    "name": PUBLISHER, "plugins": [NAME],
                    "keys": [{"public_key": hex::encode(trusted.verifying_key().as_bytes()), "revoked": false}]
                }]},
                "min_versions": std::collections::BTreeMap::from([(NAME, minimum)]),
                "fetch": fetch
            }
        });
        std::fs::write(&config, serde_json::to_string_pretty(&document).unwrap()).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "root::boot::tests::bootstrap_archive_pins_refuse_before_native_constructors",
                "--nocapture",
            ])
            .current_dir(&dir)
            .env(CHILD, "1")
            .env(MARKER, &marker)
            .env("BUSBAR_CONFIG", &config)
            .env("BUSBAR_PROVIDERS", &providers)
            .env("BUSBAR_DATA_DIR", dir.join("state"))
            .output()
            .unwrap();
        let logs = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "{tag}: the fixture exports no door, so the start is refused: {logs}"
        );
        assert_eq!(
            marker.exists(),
            constructor,
            "{tag}: the constructor ran exactly when the archive passed its pin, floor and trust: {logs}"
        );
        assert!(
            !dir.join("state/plugin-highwater.json").exists(),
            "{tag}: application floors must remain Store-only"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn provider_location_refuses_a_scheme_core_does_not_dial_and_an_omitted_target() {
    let rows: Arc<dyn PluginRows> = Arc::new(PluginRegistry::empty());
    for target in [
        "missing-foreign-claim://example.test:9443",
        "sse://example.test",
        "grpc://example.test",
        "tcp://10.0.0.1:5432",
    ] {
        let refused = locate_provider_destination(&rows, target)
            .expect_err("a URL alone never registers a transport");
        assert!(
            refused.contains("is not one core dials"),
            "{target}: {refused}"
        );
    }
    assert!(locate_provider_destination(&rows, "").is_err());
    assert!(locate_provider_destination(&rows, "example.test:9443").is_err());
}

#[test]
fn provider_location_reads_the_scheme_table_and_needs_the_carriers_supplier() {
    let none =
        locate_provider_destination_with("https://api.example.test/v1", &[], &[], &|_| false)
            .expect_err("a carrier the build assigns to no image refuses the destination");
    assert!(none.contains("no supplying transport"), "{none}");
    if crate::LINKED_CARRIERS.is_empty() {
        return;
    }
    let https = locate_provider_destination_with(
        "https://api.example.test/v1",
        crate::LINKED_CARRIERS,
        &[],
        &|_| false,
    )
    .expect("https rides the build's http carrier");
    assert_eq!(https.authority, "api.example.test:443");
    assert!(https.secure);
    assert_eq!(https.name.as_deref(), Some("api.example.test"));
    let http = locate_provider_destination_with(
        "HTTP://127.0.0.1:9000",
        crate::LINKED_CARRIERS,
        &[],
        &|_| false,
    )
    .expect("a scheme matches without regard to case");
    assert_eq!(http.authority, "127.0.0.1:9000");
    assert!(!http.secure);
}

/// A carrier the build assigns to a separately installed image is supplied exactly when the deployment admits that
/// image: a ws:// provider is refused at configuration when no message-transport image is installed.
#[test]
fn an_installed_carrier_supplies_a_destination_only_when_its_image_is_installed() {
    let installed = [crate::root::min3_framers::InstalledCarrier {
        carrier: busbar_ports::plane::core_carrier::FRAMED_DUPLEX,
        identity: "busbar-transport-ws",
    }];
    let absent =
        locate_provider_destination_with("ws://127.0.0.1:9000", &[], &installed, &|_| false)
            .expect_err("an installed carrier whose image is absent has no supplier");
    assert!(absent.contains("no supplying transport"), "{absent}");
    let other = locate_provider_destination_with("ws://127.0.0.1:9000", &[], &installed, &|id| {
        id == "busbar-transport-other"
    })
    .expect_err("another image does not supply the carrier");
    assert!(other.contains("no supplying transport"), "{other}");
    let ws = locate_provider_destination_with("ws://127.0.0.1:9000", &[], &installed, &|id| {
        id == "busbar-transport-ws"
    })
    .expect("ws rides the installed message-transport carrier");
    assert_eq!(ws.authority, "127.0.0.1:9000");
    assert!(!ws.secure);
}

/// COORD-STORE-C2 (live boot bug): when the MIN-3 walk opened and admitted the configured store, that admission
/// is the boot's store admission (taken once) and the old ABI's preparation is never entered; a boot with no
/// MIN-3 store image keeps the old path and takes nothing from the walk; a walk that reports a store it did not
/// admit refuses the boot.
#[test]
fn the_min3_walks_store_admission_is_the_boots() {
    let taken = std::cell::Cell::new(0);
    let admitted = walk_admission(true, || {
        taken.set(taken.get() + 1);
        Some(7u8)
    });
    assert_eq!(admitted, Ok(Some(7)));
    assert_eq!(taken.get(), 1, "the walk's admission is taken once");
    let old_path = walk_admission(false, || -> Option<u8> {
        panic!("the old path takes nothing from the walk")
    });
    assert_eq!(old_path, Ok(None));
    let refused = walk_admission(true, || None::<u8>).unwrap_err();
    assert!(refused.contains("no admission"), "{refused}");
}

/// MIGRATE-ON-BOOT r42 §7 D14 (C3): a record-bootstrap store witness resolves only through a
/// compiled core schema. busbar-migrations' `legacy::archive` route (1.5.5 raw-record framing of a
/// plugin instance's rows) is deleted with the crate, so an instance-scoped row is refused, never
/// adopted into a migration-scope address.
#[test]
fn a_record_bootstrap_witness_resolves_only_compiled_core_schemas() {
    use busbar_kernel::persistence::import_target::records::builtin_record_address;
    let core = "busbar.principal-transition.v1";
    let expected = builtin_record_address(core, b"head", b"baseline")
        .expect("a core schema routes")
        .expect("a compiled core schema");
    assert_eq!(bootstrap_witness(core, b"head", b"baseline"), Ok(expected));
    let scoped = busbar_kernel::host_records::record_key("plane", b"row");
    assert!(bootstrap_witness("plane-schema", &scoped, b"body").is_err());
    assert!(bootstrap_witness("unknown", b"row", b"body").is_err());
}

/// UPG-7 (#332): the plugin anti-downgrade floor is keyed by the deployment identity the store
/// keeps, never by the host name. A fresh k8s pod has a fresh host name, so a host-keyed floor is
/// off for exactly the pod a rollout starts, and its rows pile up per pod name.
#[tokio::test]
async fn the_plugin_floor_is_keyed_by_the_deployment_id_not_the_host_name() {
    if !isolated_card_case("the_plugin_floor_is_keyed_by_the_deployment_id_not_the_host_name").await
    {
        return;
    }
    let core =
        crate::root::real_store::core_over(crate::root::store_double::NativeFaults::open().await)
            .await;
    bind_plugin_floor(core.clone())
        .await
        .expect("the plugin floor binds to the opened store");
    let deployment = busbar_kernel::persistence::boot_identity::BootIdentity::new(core)
        .unwrap()
        .keep_deployment_id()
        .await
        .unwrap();
    let authority = PLUGIN_FLOOR.get().expect("the floor authority is bound");
    assert_eq!(authority.host, deployment);
    assert_ne!(authority.host, crate::root::durability::host_identity());
}

/// UPG-7 (#332), PRD-4/ARC-5 migrate-on-boot: floors a 1.6 build already wrote under host names
/// are carried into the deployment's slot on the first boot that keys by the deployment, and the
/// host rows are deleted. Two hosts sharing one Store fold into the highest floor, so no host's
/// floor is lowered; rerunning the step is a kernel test
/// (`plugin_floor_tests`).
#[tokio::test]
async fn host_keyed_plugin_floors_are_carried_into_the_deployment_slot_on_boot() {
    use busbar_kernel::persistence::plugin_floor::{Candidate, PluginFloor};
    if !isolated_card_case("host_keyed_plugin_floors_are_carried_into_the_deployment_slot_on_boot")
        .await
    {
        return;
    }
    let candidate = |version| Candidate {
        name: "busbar-store-sqlite",
        version,
        file: "busbar-store-sqlite.so",
        first_party: true,
        trusted: true,
        linked: false,
        rollback_pinned: false,
    };
    let core =
        crate::root::real_store::core_over(crate::root::store_double::NativeFaults::open().await)
            .await;
    let seed = PluginFloor::new(core.clone()).unwrap();
    for (host, version, keys) in [("pod-a", "1.6.2", 5), ("pod-b", "1.6.5", 7)] {
        seed.enforce_candidate(host, candidate(version), true)
            .await
            .unwrap();
        seed.enforce_release_keys(host, &[keys], true)
            .await
            .unwrap();
    }
    bind_plugin_floor(core.clone())
        .await
        .expect("the plugin floor binds to the opened store");
    let deployment = busbar_kernel::persistence::boot_identity::BootIdentity::new(core.clone())
        .unwrap()
        .keep_deployment_id()
        .await
        .unwrap();
    let floor = PluginFloor::new(core).unwrap();
    assert_eq!(floor.release_keys_floor(&deployment).await.unwrap(), 7);
    assert!(floor
        .enforce_candidate(&deployment, candidate("1.6.4"), false)
        .await
        .is_err());
    floor
        .enforce_candidate(&deployment, candidate("1.6.5"), false)
        .await
        .unwrap();
    for host in ["pod-a", "pod-b"] {
        assert_eq!(floor.release_keys_floor(host).await.unwrap(), 0);
        floor
            .enforce_candidate(host, candidate("1.0.0"), false)
            .await
            .unwrap();
    }
}

// ---- PD-ERR2B: the boot wait lines BUSBAR-9013 (first start) and BUSBAR-9025 (format conversion) ----

/// What the boot wait line prints for `waiting`, as the fmt layer prints it.
fn wait_line_for(waiting: busbar_kernel::persistence::startup::Waiting) -> String {
    #[derive(Clone, Default)]
    struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        log_first_start_wait(waiting);
    });
    let bytes = buf.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

/// BUSBAR-9013: waiting on another writer's first start names the owner, how long ago its
/// progress last changed, and when this process takes over; it is not the 9025 line.
#[test]
fn a_wait_on_a_first_start_logs_busbar_9013_naming_the_owner_and_the_takeover() {
    let owner = [0xab; 16];
    let text = wait_line_for(busbar_kernel::persistence::startup::Waiting {
        owner,
        since_change: std::time::Duration::from_secs(12),
        window: std::time::Duration::from_secs(60),
        migrating: false,
    });
    assert_eq!(text.lines().count(), 1, "one line: {text}");
    assert!(text.contains("diag=BUSBAR-9013"), "{text}");
    assert!(!text.contains("diag=BUSBAR-9025"), "{text}");
    assert!(text.contains(&"ab".repeat(16)), "names the owner: {text}");
    assert!(text.contains("since_change_s=12"), "{text}");
    assert!(text.contains("takeover_in_s=48"), "{text}");
    assert!(text.contains("WARN"), "a warning: {text}");
}

/// BUSBAR-9025: waiting on another owner's record-format conversion names the owner, how long
/// ago the conversion last changed, and when this process claims it; it is not the 9013 line.
#[test]
fn a_wait_on_a_format_conversion_logs_busbar_9025_naming_the_owner_and_the_claim() {
    let owner = [0xcd; 16];
    let text = wait_line_for(busbar_kernel::persistence::startup::Waiting {
        owner,
        since_change: std::time::Duration::from_secs(5),
        window: std::time::Duration::from_secs(30),
        migrating: true,
    });
    assert_eq!(text.lines().count(), 1, "one line: {text}");
    assert!(text.contains("diag=BUSBAR-9025"), "{text}");
    assert!(!text.contains("diag=BUSBAR-9013"), "{text}");
    assert!(text.contains(&"cd".repeat(16)), "names the owner: {text}");
    assert!(text.contains("since_change_s=5"), "{text}");
    assert!(text.contains("claim_in_s=25"), "{text}");
    assert!(text.contains("WARN"), "a warning: {text}");
}

fn waiting_on(migrating: bool) -> busbar_kernel::persistence::startup::Waiting {
    busbar_kernel::persistence::startup::Waiting {
        owner: [0xab; 16],
        since_change: std::time::Duration::from_secs(12),
        window: std::time::Duration::from_secs(30),
        migrating,
    }
}

/// BUSBAR-9013: a starter waiting on another writer's first start of the same dataset logs one
/// WARN naming that writer, the seconds since its last change and the seconds left to takeover.
#[test]
fn a_second_starter_of_one_dataset_logs_busbar_9013_while_waiting() {
    let (guard, captured) = crate::root::test_plugins::capture_logs();
    log_first_start_wait(waiting_on(false));
    drop(guard);
    let logged = crate::root::test_plugins::captured_text(&captured);
    assert_eq!(
        logged.matches("BUSBAR-9013").count(),
        1,
        "exactly one BUSBAR-9013 line: {logged}"
    );
    assert!(!logged.contains("BUSBAR-9025"), "{logged}");
    assert!(logged.contains("WARN"), "{logged}");
    assert!(
        logged.contains(&format!("owner={}", "ab".repeat(16))),
        "{logged}"
    );
    assert!(logged.contains("since_change_s=12"), "{logged}");
    assert!(logged.contains("takeover_in_s=18"), "{logged}");
}

/// BUSBAR-9025: a starter waiting on another writer's record-format conversion of the dataset logs
/// one WARN naming that writer and the seconds left before it may claim the conversion.
#[test]
fn a_starter_waiting_on_anothers_format_conversion_logs_busbar_9025_before_binding() {
    let (guard, captured) = crate::root::test_plugins::capture_logs();
    log_first_start_wait(waiting_on(true));
    drop(guard);
    let logged = crate::root::test_plugins::captured_text(&captured);
    assert_eq!(
        logged.matches("BUSBAR-9025").count(),
        1,
        "exactly one BUSBAR-9025 line: {logged}"
    );
    assert!(!logged.contains("BUSBAR-9013"), "{logged}");
    assert!(logged.contains("WARN"), "{logged}");
    assert!(
        logged.contains(&format!("owner={}", "ab".repeat(16))),
        "{logged}"
    );
    assert!(logged.contains("since_change_s=12"), "{logged}");
    assert!(logged.contains("claim_in_s=18"), "{logged}");
}

fn seal_fips_attested_test_artifact(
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

    let signer = SigningKey::from_bytes(&[199; 32]);
    let root_key = ReleaseKey::Ed25519(root.verifying_key());
    let signing_key = ReleaseKey::Ed25519(signer.verifying_key());
    let signer_id = wire::key_id(&signing_key);
    let expires = wire::parse_time("2100-01-01T00:00:00Z").expect("test expiry is valid");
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
    let keys_bytes = wire::canonical(&keys_payload).expect("test keys canonicalize");
    let keys_envelope = wire::write_envelope(
        &keys_payload,
        &[(
            wire::key_id(&root_key),
            root.sign(&keys_bytes).to_bytes().to_vec(),
        )],
    )
    .expect("test root envelope encodes");
    let targets_payload = wire::targets_signed(&targets);
    let targets_bytes = wire::canonical(&targets_payload).expect("test targets canonicalize");
    let targets_envelope = wire::write_envelope(
        &targets_payload,
        &[(signer_id, signer.sign(&targets_bytes).to_bytes().to_vec())],
    )
    .expect("test signer envelope encodes");
    manifest.signature =
        wire::write_seal(&keys_envelope, &targets_envelope).expect("test seal encodes");
    manifest
}

#[test]
fn fips_full_plugin_scan_validate_and_strict_mode_policy() {
    use crate::root::loader::sign::{
        sha256_hex, sign, FipsBackend, FirstPartyKey, Manifest, SigningKey, FIRST_PARTY_PUBLISHER,
    };
    use busbar_contract::plugin_rows::{FipsStatus, PluginRows as _};

    let dir = scratch("fips-full-plugins");
    let store_abi = crate::root::loader::supported_abi("store").expect("store abi");
    let release_root = SigningKey::from_bytes(&[0x41; 32]);
    let acme_key = SigningKey::from_bytes(&[0x42; 32]);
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
        std::fs::write(dir.join(file), pkg).expect("tarball writes");
    };

    let lib_fipsver = b"\x7fELF fips-verified first-party store";
    write_pkg(
        "busbar-store-fipsver.tar.gz",
        seal_fips_attested_test_artifact(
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
        seal_fips_attested_test_artifact(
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

    // Known non-FIPS store plugin even if sealed with FIPS gate attestation: classified
    // `known_non_fips` by `[package.metadata.busbar.known-non-fips]`.
    let lib_oracle = b"\x7fELF oracle non-fips store";
    write_pkg(
        "busbar-store-oracle.tar.gz",
        seal_fips_attested_test_artifact(
            &release_root,
            mk("busbar-store-oracle", "oracle", FIRST_PARTY_PUBLISHER),
            lib_oracle,
            Some(("fips", &["crypto-graph", "fips-verify"])),
        ),
        lib_oracle,
    );

    let yaml_for = |strict: bool| {
        format!(
            "enabled: true\ndir: {:?}\ntrust:\n  allow_untrusted: true\n  fips_strict: {strict}\n  publishers:\n    - name: acme\n      plugins: [acme-store-thirdparty]\n      keys:\n        - public_key: {acme_pub}\n          revoked: false\n",
            dir.to_string_lossy()
        )
    };
    let open_cfg: PluginsCfg = busbar_contract::yaml::from_str(&yaml_for(false))
        .expect("plugins.trust.fips_strict: false parses");
    let strict_cfg: PluginsCfg = busbar_contract::yaml::from_str(&yaml_for(true))
        .expect("plugins.trust.fips_strict: true parses");

    let mut open_policy =
        trust_policy(&open_cfg, busbar_contract::release::RELEASE).expect("open policy builds");
    open_policy.first_party_keys = vec![FirstPartyKey::unnamed(release_root.verifying_key())];
    let mut strict_policy =
        trust_policy(&strict_cfg, busbar_contract::release::RELEASE).expect("strict policy builds");
    strict_policy.first_party_keys = vec![FirstPartyKey::unnamed(release_root.verifying_key())];

    let (open_registry, strict_registry) = {
        let _fips = FipsBackend::link();
        let open = crate::root::loader::scan_and_validate(&dir, &open_policy)
            .expect("default FIPS scan admits all plugins");
        let strict = crate::root::loader::scan_and_validate(&dir, &strict_policy)
            .expect("strict FIPS scan skips non-compliant plugins cleanly");
        (open, strict)
    };
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        open_registry.loadable().len(),
        5,
        "all 5 plugins load by default"
    );
    let skipped_lines: Vec<String> = open_registry
        .skipped()
        .iter()
        .map(|s| format!("{}: {}", s.file, s.reason))
        .collect();
    assert!(
        skipped_lines.is_empty(),
        "no plugins skipped by default: {skipped_lines:?}"
    );

    let fv = open_registry
        .fips_status("busbar-store-fipsver")
        .expect("fipsver classified");
    assert_eq!(fv.status, FipsStatus::FipsVerified, "{fv:?}");
    assert!(fv.reason.is_none(), "{fv:?}");

    let or = open_registry
        .fips_status("busbar-store-oracle")
        .expect("oracle classified");
    assert_eq!(or.status, FipsStatus::KnownNonFips, "{or:?}");
    assert!(
        or.reason.as_deref().is_some_and(|r| !r.is_empty()),
        "{or:?}"
    );

    for name in [
        "busbar-store-unattested",
        "acme-store-thirdparty",
        "acme-store-unsigned",
    ] {
        let unv = open_registry
            .fips_status(name)
            .expect("unverified classified");
        assert_eq!(unv.status, FipsStatus::Unverified, "{name}: {unv:?}");
        assert!(
            unv.reason.as_deref().is_some_and(|r| !r.is_empty()),
            "{unv:?}"
        );
    }

    let validate_warnings = crate::root::cli::fips_validate_warnings(&open_registry);
    assert_eq!(
        validate_warnings.len(),
        4,
        "4 BUSBAR-6022 warnings expected: {validate_warnings:?}"
    );
    let validate_joined = validate_warnings.join("\n");
    for name in [
        "busbar-store-oracle",
        "busbar-store-unattested",
        "acme-store-thirdparty",
        "acme-store-unsigned",
    ] {
        assert!(
            validate_joined.contains(name) && validate_joined.contains("BUSBAR-6022"),
            "{name} missing from {validate_joined}"
        );
    }
    assert!(
        !validate_joined.contains("busbar-store-fipsver"),
        "fipsver must not warn: {validate_joined}"
    );

    let strict_loaded: Vec<String> = strict_registry
        .loadable()
        .iter()
        .map(|r| r.manifest.name.clone())
        .collect();
    assert_eq!(strict_loaded, ["busbar-store-fipsver"]);
    assert_eq!(strict_registry.skipped().len(), 4);
}
