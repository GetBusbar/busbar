// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C3 retains the old normalizer tests' refusal/no-loss property through the approved plan.
//! Unsupported pre-1.5.5 transformations are intentionally not reproduced (MIGRATE-ON-BOOT 1a).

#[test]
fn malformed_or_retired_inputs_are_refused_without_mutating_the_authored_document() {
    crate::dist_root_install::install();
    let grammar = busbar_kernel::config::Grammar::new(
        busbar_kernel::config::secret::live_axis()
            .map(busbar_contract::secret::SecretAxis::sugars)
            .unwrap_or_default(),
        Default::default(),
        Vec::new(),
    );
    let cases = [
        "auth: opaque\nadmin_auth: [test-idp-double]\n",
        "auth: {admin_auth: opaque}\nadmin_auth: [test-idp-double]\n",
        "auth: opaque\ngovernance: {admin_token: '${ADMIN_TOKEN}'}\n",
        "auth: {upstream_credentials: caller}\npools: [unread]\n",
        "global_hooks: [screen]\npools: [unread]\n",
        "global_hooks: [screen]\npools: {hooks: opaque}\n",
        "group_map: {staff: opaque}\n",
        "group_map: {staff: {rpm_limit: 3, future_cap: 7}}\n",
        "governance: {budget_groups: {staff: opaque}}\n",
        "governance: {budget_groups: {staff: {max_budget_cents: 3, future_cap: 7}}}\n",
        "identity-providers: opaque\n",
        "identity-providers: [opaque]\n",
        "auth: [opaque]\n",
        "auth: {chain: opaque}\n",
        "store: opaque\n",
        "store: 7\n",
        "budget_period: yearly\n",
        "tool_pools: {unreleased: {members: [a]}}\n",
        "agent_pools: {unreleased: {members: [a]}}\n",
    ];
    for (index, source) in cases.iter().enumerate() {
        let dir =
            std::env::temp_dir().join(format!("busbar-c3-strict-{}-{index}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        std::fs::write(&path, source).unwrap();
        std::fs::write(dir.join("providers.yaml"), "{}\n").unwrap();
        let facts = busbar_migrate::Facts::of_process(Vec::new(), Vec::new(), "BUSBAR_PROVIDERS");
        let check = |text: &str, _: Option<&str>| {
            busbar_kernel::config::deploy_from_yaml_str(text, &grammar)
                .map(drop)
                .map_err(|error| error.to_string())
        };
        let refused = busbar_migrate::plan(&busbar_migrate::Inputs::new(&path, &facts, &check))
            .expect_err("malformed or retired input must not be normalized into validity");
        assert!(
            matches!(refused.word(), "CONFIG" | "UNSUPPORTED"),
            "case {index}: {refused}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), *source);
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        files.sort();
        assert_eq!(files, ["config.yaml", "providers.yaml"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// The plan keeps an unknown module as written (`busbar_migrate` former_builtins
/// `report_plugins`; `store: [module]` is the positional store form); the boot's own judgement
/// refuses it (D66). The refusal and no-mutation properties of the retired plan cases, on the
/// path that refuses.
#[test]
fn an_unknown_export_module_is_refused_at_boot_without_mutating_the_authored_document() {
    crate::dist_root_install::install();
    let cases = [
        (
            "export: {\"7\": {module: unknown-sink, settings: {keep: original}}}\n",
            "unknown-sink",
        ),
        ("store: [opaque]\n", "opaque"),
    ];
    for (index, (source, module)) in cases.into_iter().enumerate() {
        let dir =
            std::env::temp_dir().join(format!("busbar-c3-boot-{}-{index}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        std::fs::write(&path, source).unwrap();
        std::fs::write(dir.join("providers.yaml"), "{}\n").unwrap();
        let providers = dir.join("providers.yaml");
        let refused = busbar_kernel::rt::multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the validation runtime")
            .block_on(crate::root::cli::validate_judged(
                &path,
                Some(&providers),
                false,
            ))
            .map(drop)
            .expect_err("an unknown module must be refused at boot")
            .render();
        assert!(refused.contains(module), "case {index}: {refused}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        files.sort();
        assert_eq!(files, ["config.yaml", "providers.yaml"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// A blank `store.module` names no image: `--validate` and boot report the validator's
/// BUSBAR-3120 ("store.module must be non-empty"), not a missing bootstrap image (BUSBAR-3015).
#[test]
fn a_blank_store_module_is_refused_as_3120_not_as_a_missing_bootstrap_image() {
    crate::dist_root_install::install();
    let source = "config_version: 1\n\
listen: \"127.0.0.1:0\"\n\
admin_listen: \"127.0.0.1:0\"\n\
listen_insecure_transport: {\"accept\":[\"plaintext\"],\"reason\":\"Loopback signoff fixture\"}\n\
admin_listen_insecure_transport: {\"accept\":[\"plaintext\"],\"reason\":\"Loopback signoff fixture\"}\n\
auth: {\"chain\":[\"anonymous\"]}\n\
providers: {}\n\
store: {\"module\":\"\"}\n";
    let dir = std::env::temp_dir().join(format!("busbar-blank-store-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    std::fs::write(&path, source).unwrap();
    std::fs::write(dir.join("providers.yaml"), "{}\n").unwrap();
    let providers = dir.join("providers.yaml");
    let refused = busbar_kernel::rt::multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("the validation runtime")
        .block_on(crate::root::cli::validate_judged(
            &path,
            Some(&providers),
            false,
        ))
        .map(drop)
        .expect_err("a blank store.module must be refused")
        .render();
    assert!(
        refused.contains(
            "BUSBAR-3120: store.module must be non-empty; name the configured Store plugin."
        ),
        "{refused}"
    );
    assert!(
        !refused.contains("no admitted bootstrap image"),
        "{refused}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
