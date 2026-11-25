// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_kernel::state::App;
use std::sync::Arc;

#[tokio::test]
async fn actual_operator_and_signing_file_reload_preserves_governance_and_fails_closed() {
    const CHILD: &str = "BUSBAR_OPERATOR_FILE_RELOAD_CHILD";
    const WITNESS: &str = "ACTUAL_OPERATOR_FILE_RELOAD_COMPLETED";
    if std::env::var_os(CHILD).is_none() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let name = std::thread::current().name().unwrap().to_owned();
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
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
                assert!(status.success(), "{status}: {output}");
                assert!(
                    output.contains(WITNESS)
                        || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
                    "exact child completed no witness: {output}"
                );
                return;
            }
            assert!(
                std::time::Instant::now() < until,
                "operator reload timed out"
            );
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
    }
    crate::dist_root_install::install();
    let directory = plugins::scratch("actual-operator-file-reload");
    let library = crate::root::test_plugins::application_store_library();
    let store = crate::root::test_plugins::native_image(&library).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    std::fs::write(
        directory.join("store.tar.gz"),
        plugins::signed(
            &crate::dist_root_install::release_key(),
            manifest,
            &std::fs::read(library).unwrap(),
        ),
    )
    .unwrap();
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    let signing_path = directory.join("signing-key");
    std::fs::write(&signing_path, hex::encode([7u8; 32])).unwrap();
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::root::test_plugins::bind_operator_with_plugins(&plugin_config);
    let sha = |token: &str| crate::root::test_plugins::sha256(token.as_bytes());
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    // The documented rotation names the old key first in `auth.signing_keys_verify_only`.
    let previous_path = directory.join("previous-signing-key");
    let build = async |prior: Option<&App>, operator_sha: &str, rotating: bool| {
        let mut auth = serde_json::json!({
            "chain": [],
            "admin_auth": [operator],
            "signing_key": {"file": signing_path}
        });
        if rotating {
            auth["signing_keys_verify_only"] = serde_json::json!([{"file": previous_path}]);
        }
        let deploy = busbar_kernel::config::deploy_from_deserializer(
            serde_json::json!({
                "providers": {},
                "identity-providers": {(operator): {
                    "module": operator,
                    "settings": {"sha256": operator_sha}
                }},
                "auth": auth,
                "store": {"module": store, "settings": settings},
                "advanced": {}
            }),
            &crate::root::boot::axis_test_grammar(),
        )
        .map_err(|error| error.to_string())?;
        let config = busbar_kernel::config::resolve(&deploy, &Default::default())
            .map_err(|errors| errors.join("; "))?;
        // The configuration the native admin chain is installed for (`RootCfg` is not `Clone`).
        let admin_config = crate::root::test_plugins::plaintext_listeners(
            busbar_kernel::config::resolve(&deploy, &Default::default())
                .map_err(|errors| errors.join("; "))?,
        );
        let (anchor, rules, serving) = if let Some(prior) = prior {
            (
                prior
                    .governance
                    .as_ref()
                    .ok_or("prior governance missing")?
                    .core_store_handle()
                    .map_err(|error| error.to_string())?,
                crate::root::min3_boot::fixture::carry(prior.root_rules.clone(), rules.clone()),
                None,
            )
        } else {
            let (opened, serving) =
                crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
                    .await?
                    .admit_serving()
                    .await;
            (opened.core, opened.rules, Some(serving))
        };
        let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())?;
        let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
            crate::root::test_plugins::plaintext_listeners(config),
            plugin_config.clone(),
            Some(overlay),
            Default::default(),
            Default::default(),
            (None, None),
            prior,
            &rules,
            Some(anchor),
            prior.is_none(),
        )
        .await?;
        Ok::<_, String>((app, rotate, limits, serving, admin_config))
    };
    let (prior, rotate, limits, serving, _) = build(None, &sha("tok-v1"), false)
        .await
        .expect("normal cold root builds");
    let serving = serving.expect("a cold build admits its serving fixture");
    limits.stage_boot();
    let _book = crate::root::boot::book(&prior, &store)
        .await
        .expect("same Store boot history binds");
    limits.keep().await.unwrap();
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let gov = prior.governance.as_ref().unwrap().clone();
    let now = busbar_kernel::store::now();
    let (_, old_token) = gov
        .mint_signed_async(
            busbar_kernel::governance::NewKeySpec {
                name: "before-rotation".into(),
                ..Default::default()
            },
            now + 3600,
            now,
        )
        .await
        .unwrap();
    assert!(gov
        .verify_token(old_token.expose(&busbar_kernel::seal::lend()), now, None)
        .is_some());
    std::fs::write(&signing_path, hex::encode([9u8; 32])).unwrap();
    // A reload that changes the operator credential is applied (owner's rule Q4-RELOAD-CRED;
    // proven in `root::min3_admin_auth`), but not one the bare signing-key replacement below
    // refuses: that build fails closed on the key, and a refused build writes no operator row.
    let operator_change = match build(Some(&prior), &sha("tok-v2"), false).await {
        Err(refusal) => refusal,
        Ok(_) => panic!("a bare signing-key replacement over sealed state must be refused"),
    };
    assert!(operator_change.contains("BUSBAR-8040"), "{operator_change}");
    assert!(
        !busbar_kernel::audit::auditlog::held_operator_rows()
            .iter()
            .any(|row| row.contains("operator:reloaded/")),
        "a refused reload writes no operator row"
    );
    // Replacing the key the store's sealed state rests on without naming the old key as previous
    // fails closed (BUSBAR-8040): nothing is installed and the running signer still verifies.
    let bare_replacement = match build(Some(&prior), &sha("tok-v1"), false).await {
        Err(refusal) => refusal,
        Ok(_) => panic!("a bare signing-key replacement over sealed state must be refused"),
    };
    assert!(
        bare_replacement.contains("BUSBAR-8040"),
        "{bare_replacement}"
    );
    assert!(
        gov.verify_token(old_token.expose(&busbar_kernel::seal::lend()), now, None)
            .is_some(),
        "a refused replacement leaves the running signer installed"
    );
    std::fs::write(&previous_path, hex::encode([7u8; 32])).unwrap();
    let (mut next, rotate, limits, _, next_config) = build(Some(&prior), &sha("tok-v1"), true)
        .await
        .expect("actual reload resolves the rotated signing file");
    assert!(
        Arc::ptr_eq(next.governance.as_ref().unwrap(), &gov),
        "reload retains actual keys and ledgers"
    );
    limits.keep().await.unwrap();
    rotate
        .expect("changed credentials install only on commit")
        .await;
    assert!(gov
        .verify_token(old_token.expose(&busbar_kernel::seal::lend()), now, None)
        .is_none());
    let (_, fresh) = gov
        .mint_signed_async(
            busbar_kernel::governance::NewKeySpec {
                name: "after-rotation".into(),
                ..Default::default()
            },
            now + 3600,
            now,
        )
        .await
        .unwrap();
    assert!(gov
        .verify_token(fresh.expose(&busbar_kernel::seal::lend()), now, None)
        .is_some());
    // A native admin node judges only a request it was handed: each credential is presented as
    // the original charged request of an admission on the reloaded generation. Serving installs
    // the generation's native admin chain over its opened auth instances (and settles its issuer
    // of core credentials) before any admin request is judged; the reloaded generation is given
    // the same here, so the verdict below is the native node's and not a generation without one.
    let _admin = serving
        .install_admin(&next_config, &mut next, &[])
        .await
        .expect("the reloaded generation installs its native admin chain");
    for (credential, want) in [("tok-v1", true), ("tok-v2", false)] {
        use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
        use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "authorization",
            format!("Bearer {credential}").parse().unwrap(),
        );
        let handle = Arc::new(busbar_kernel::state::AppHandle::new(Arc::new(next.clone())));
        let selected = handle.load();
        let id = busbar_kernel::state::InvocationId::from_request_id(
            std::num::NonZeroU64::new(selected.next_request_id()).unwrap(),
        );
        let process = ProcessAdmission::new(2);
        let lease = process.try_enter(AdmissionClass::Operator).unwrap();
        let value = format!("Bearer {credential}");
        let fields = [("authorization", value.as_bytes())];
        let request = ChargedRequestSnapshot::capture(
            SnapshotInput {
                method: "GET",
                path: "/api/v1/admin/audit",
                query: "",
                query_present: false,
                authority: "",
                headers: fields.iter().copied(),
                peer: "",
                tls_peer_cert: &[],
                body: &[],
                now_s: busbar_kernel::store::now(),
            },
            &lease,
        )
        .unwrap();
        let invocation = busbar_kernel::auth::native_admin::Invocation {
            handle,
            selected,
            id,
            cx: busbar_kernel::auth::admin_call_context(id),
            request,
        };
        let verdict = busbar_kernel::auth::admin_verdict_for(invocation, &headers).await;
        let admitted = match verdict.claim {
            Some(pending) => Some(pending.complete_admin().await.unwrap()),
            None => None,
        };
        assert_eq!(admitted.is_some(), want, "{credential}");
        assert_eq!(
            busbar_kernel::auth::dry_run_admin_scope_for(&next, &headers, admitted.as_ref())
                .await
                .allows(busbar_contract::authz::Scope::Full),
            want,
            "{credential}"
        );
    }
    std::fs::remove_file(&signing_path).unwrap();
    let refusal = match build(Some(&next), &sha("tok-v1"), true).await {
        Err(refusal) => refusal,
        Ok(_) => panic!("missing signing ref must refuse reload"),
    };
    assert!(refusal.contains("signing_key"), "{refusal}");
    assert!(
        gov.verify_token(fresh.expose(&busbar_kernel::seal::lend()), now, None)
            .is_some(),
        "failed candidate preserves committed signer"
    );
    std::fs::write(&signing_path, hex::encode([9u8; 32])).unwrap();
    // The operator's settings are opaque to the kernel build: the operator credential's own auth
    // image judges them when serving opens its instance (`min3_boot::finish`, before `main` installs
    // the admin chain), so a cold boot is refused there. The fixture opens the instance as serving
    // does (`install_admin`); a refusal by the build itself is accepted too.
    for blank in ["", "   ", "\n\t "] {
        let refusal = match build(None, blank, true).await {
            Err(refusal) => refusal,
            Ok((mut cold, _, _, serving, cold_config)) => match serving
                .expect("a cold build admits its serving fixture")
                .install_admin(&cold_config, &mut cold, &[])
                .await
            {
                Err(refusal) => refusal,
                Ok(_) => panic!("blank operator credential hash must refuse cold boot"),
            },
        };
        assert!(refusal.contains(operator), "{refusal}");
        assert!(
            refusal.contains("SHA-256 digest as 64 lowercase hex characters"),
            "{refusal}"
        );
    }
    println!("{WITNESS}");
}
