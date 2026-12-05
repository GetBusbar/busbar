// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::test_common as common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use busbar_contract::plugin_rows::PluginRows;
use busbar_kernel::config::{PluginsCfg, StoreCfg};
use busbar_plugin_loader::sign::Manifest;

fn tmp_plugin_dir(tag: &str) -> PathBuf {
    common::plugins::scratch(&format!("preflight-scan-{tag}"))
}

fn plugin_manifest(name: &str, alias: &str, publisher: &str) -> Manifest {
    let mut m = common::plugins::manifest("store", name, publisher);
    m.alias = alias.into();
    m.version = "1.5.0".into();
    m
}

fn unsigned_tarball(mut m: Manifest, lib: &[u8]) -> Vec<u8> {
    m.sha256 = busbar_plugin_loader::sign::sha256_hex(lib);
    busbar_plugin_loader::tarball::package(&m, "lib.so", lib).unwrap()
}

fn plugins_cfg(dir: &Path, enabled: bool) -> PluginsCfg {
    PluginsCfg {
        enabled,
        dir: dir.to_string_lossy().into_owned(),
        ..Default::default()
    }
}

fn gov_with_store(store: &str) -> StoreCfg {
    StoreCfg {
        module: store.to_string(),
        settings: serde_json::Map::new().into(),
        insecure_transport: None,
        private_reach: None,
    }
}

fn preflight(
    store: Option<&StoreCfg>,
    plugins: &PluginsCfg,
) -> Result<Arc<dyn PluginRows>, String> {
    crate::dist_root_install::install();
    busbar_kernel::plugins_preflight(
        store,
        None,
        &Default::default(),
        &Default::default(),
        plugins,
        &Default::default(),
    )
}

#[test]
fn disabled_plugins_are_inert_even_when_present() {
    let dir = tmp_plugin_dir("inert");
    let tarball = unsigned_tarball(plugin_manifest("acme-store-x", "x", "acme"), b"lib");
    std::fs::write(dir.join("x.tar.gz"), tarball).unwrap();

    std::fs::write(dir.join("junk.tar.gz"), b"not a tarball").unwrap();
    let reg = preflight(None, &plugins_cfg(&dir, false)).expect("inert");
    assert!(reg.loadable().is_empty() && reg.skipped().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn configured_store_with_untrusted_plugin_fails_boot_with_naming_error() {
    let dir = tmp_plugin_dir("untrusted-store");
    let tarball = unsigned_tarball(
        plugin_manifest("busbar-store-held", "held", "acme"),
        b"unsigned lib bytes",
    );
    std::fs::write(dir.join("held.tar.gz"), tarball).unwrap();

    let err = preflight(Some(&gov_with_store("held")), &plugins_cfg(&dir, true)).unwrap_err();
    assert!(
        err.contains("busbar-store-held") || err.contains("'held'"),
        "names the plugin: {err}"
    );
    assert!(
        err.contains("allow_untrusted"),
        "carries the exact opt-in flag to set: {err}"
    );

    let mut cfg = plugins_cfg(&dir, true);
    cfg.trust.allow_untrusted = true;
    let reg = preflight(Some(&gov_with_store("held")), &cfg)
        .expect("allow_untrusted permits the unsigned store plugin at boot");
    assert!(reg.resolve("held").is_some(), "alias resolves");
    assert!(
        reg.resolve("busbar-store-held").is_some(),
        "canonical name resolves"
    );
    let reg2 = preflight(Some(&gov_with_store("busbar-store-held")), &cfg)
        .expect("the canonical name is equally valid as governance.store");
    assert!(reg2.resolve("busbar-store-held").is_some());
    let forged_busbar = unsigned_tarball(
        plugin_manifest("busbar-store-held", "held", "busbar"),
        b"unsigned lib bytes",
    );
    std::fs::write(dir.join("held.tar.gz"), forged_busbar).unwrap();
    for allow_untrusted in [false, true] {
        cfg.trust.allow_untrusted = allow_untrusted;
        let refused = preflight(Some(&gov_with_store("held")), &cfg).unwrap_err();
        assert!(
            refused.contains("busbar-store-held") || refused.contains("'held'"),
            "names refused Busbar artifact: {refused}"
        );
        assert!(
            refused.contains("release seal"),
            "Busbar proof remains mandatory: {refused}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_manifest_in_enabled_dir_fails_boot() {
    let dir = tmp_plugin_dir("invalid-any");
    std::fs::write(dir.join("junk.tar.gz"), b"not a tarball at all").unwrap();
    let err = preflight(None, &plugins_cfg(&dir, true)).unwrap_err();
    assert!(err.contains("junk.tar.gz"), "names the file: {err}");
    assert!(err.contains("plugin validation failed"), "got {err}");

    std::fs::remove_file(dir.join("junk.tar.gz")).unwrap();
    let mut m = plugin_manifest("acme-store-x", "x", "acme");
    m.sha256 = busbar_plugin_loader::sign::sha256_hex(b"OTHER bytes");
    let tarball = busbar_plugin_loader::tarball::package(&m, "lib.so", b"real bytes").unwrap();
    std::fs::write(dir.join("sha.tar.gz"), tarball).unwrap();
    let err = preflight(None, &plugins_cfg(&dir, true)).unwrap_err();
    assert!(err.contains("integrity"), "names the sha mismatch: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn alias_conflict_fails_boot_naming_both() {
    let dir = tmp_plugin_dir("conflict");
    let mut cfg = plugins_cfg(&dir, true);
    cfg.trust.allow_untrusted = true;
    let a = unsigned_tarball(
        plugin_manifest("busbar-store-kv-plugin", "kv", "other-publisher"),
        b"a",
    );
    let b = unsigned_tarball(plugin_manifest("acme-store-kv", "kv", "acme"), b"b");
    std::fs::write(dir.join("a.tar.gz"), a).unwrap();
    std::fs::write(dir.join("b.tar.gz"), b).unwrap();
    let err = preflight(None, &cfg).unwrap_err();
    assert!(
        err.contains("busbar-store-kv-plugin") && err.contains("acme-store-kv"),
        "names both plugins: {err}"
    );
    assert!(err.contains("alias conflict"), "got {err}");
    let _ = std::fs::remove_dir_all(&dir);
}
