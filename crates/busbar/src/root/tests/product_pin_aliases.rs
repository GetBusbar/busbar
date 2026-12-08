// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A PINNED PLUGIN IS PACKED UNDER ITS REGISTERED ALIAS. CI packs every product row of
//! `scripts/ci-product-pins.json` with `pack --alias <row alias>`, and the signed manifest folds that
//! word into the plugin's `former_names` (ABI-MIN3-INTERFACE §7.1). The loader keeps one name space
//! for every kind: a word that two admitted plugins answer to is a `NameConflict` (§11.2, §16.90;
//! MIGRATE-ON-BOOT §2 "a word equal to another registered identity or word"). So a pin row whose
//! alias drifts from `plugins.yaml` ships a tarball that answers to a word the plugin never declared.
//! When that word belongs to another shipped plugin, the two refuse each other in one plugins dir:
//! busbar-export-file packed as `file` collided with busbar-secret-file's `file`.

use busbar_contract::yaml::ValueExt;
use std::collections::BTreeMap;

const PINS: &str = include_str!("../../../../../scripts/ci-product-pins.json");
const REGISTRY: &str = include_str!("../../../../../plugins.yaml");

/// `(repo, alias)` for each item of `list` under `key` in `text`.
fn aliases(text: &str, key: &str, what: &str) -> Vec<(String, String)> {
    let doc: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(text).unwrap_or_else(|e| panic!("{what} parses: {e}"));
    let items = doc
        .at(key)
        .as_sequence()
        .unwrap_or_else(|| panic!("{what}: `{key}` is a list"));
    items
        .iter()
        .map(|p| {
            let field = |k: &str| {
                p.at(k)
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| panic!("{what}: every `{key}` item names its {k}"))
            };
            (field("repo"), field("alias"))
        })
        .collect()
}

#[test]
fn every_pinned_plugin_is_packed_under_its_registered_alias_and_no_word_is_claimed_twice() {
    let registered: BTreeMap<String, String> = aliases(REGISTRY, "plugins", "plugins.yaml")
        .into_iter()
        .collect();
    let pinned = aliases(PINS, "products", "scripts/ci-product-pins.json");
    assert!(!pinned.is_empty(), "ci-product-pins.json pins no product");
    let mut wrong = Vec::new();
    let mut owner: BTreeMap<&str, &str> = BTreeMap::new();
    for (repo, alias) in &pinned {
        match registered.get(repo) {
            None => wrong.push(format!("{repo}: pinned, but plugins.yaml has no entry for it")),
            Some(want) if want != alias => wrong.push(format!(
                "{repo}: pinned with alias `{alias}`, but plugins.yaml registers `{want}`; CI would \
                 pack it to answer to a word it never declared"
            )),
            Some(_) => {}
        }
        if let Some(first) = owner.insert(alias, repo) {
            wrong.push(format!(
                "`{alias}` is the pinned alias of both {first} and {repo}: the loader refuses the \
                 pair NameConflict in one plugins dir, whatever their kinds"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Repos of `list` under `key` in `text`, each with whether its row carries a `declares` key.
fn declares_keys(text: &str, key: &str, what: &str) -> BTreeMap<String, bool> {
    let doc: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(text).unwrap_or_else(|e| panic!("{what} parses: {e}"));
    doc.at(key)
        .as_sequence()
        .unwrap_or_else(|| panic!("{what}: `{key}` is a list"))
        .iter()
        .map(|p| {
            let repo = p
                .at("repo")
                .as_str()
                .unwrap_or_else(|| panic!("{what}: every `{key}` item names its repo"))
                .to_string();
            (repo, p.get("declares").is_some())
        })
        .collect()
}

/// busbar-export-file is a native-image plugin: the packer refuses `--declares-file` for it (its
/// metadata comes from the signed image) and the `export-file/declares.json` it named was deleted
/// from the plugin repo. Neither registry may keep the dead pointer, and the two must agree on which
/// rows carry a `declares` key.
#[test]
fn the_export_file_row_carries_no_declares_key_and_both_registries_agree_on_it() {
    let registered = declares_keys(REGISTRY, "plugins", "plugins.yaml");
    let pinned = declares_keys(PINS, "products", "scripts/ci-product-pins.json");
    let mut wrong = Vec::new();
    for (what, rows) in [
        ("plugins.yaml", &registered),
        ("ci-product-pins.json", &pinned),
    ] {
        match rows.get("busbar-export-file") {
            None => wrong.push(format!("{what}: no busbar-export-file row")),
            Some(true) => wrong.push(format!(
                "{what}: the busbar-export-file row still carries `declares`, a file that no longer \
                 exists and that the packer refuses for a native image"
            )),
            Some(false) => {}
        }
    }
    for (repo, pin_has) in &pinned {
        if let Some(reg_has) = registered.get(repo) {
            if reg_has != pin_has {
                wrong.push(format!(
                    "{repo}: `declares` is {} in plugins.yaml but {} in ci-product-pins.json",
                    if *reg_has { "present" } else { "absent" },
                    if *pin_has { "present" } else { "absent" },
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// EVERY REGISTERED PLUGIN IS A PINNED PRODUCT. busbar-release builds a GetBusbar plugin only when
/// `scripts/ci-product-pins.json` names it as a product agreeing with its `data/release-plugins.tsv`
/// row (`build.rs` `pin_in`: "names no product ... a GetBusbar plugin is an engine product"), and the
/// drop pack steps pack exactly the pinned rows. A `plugins.yaml` plugin with no product row is
/// therefore one the release refuses to build: busbar-hook-guardrails (164) was registered here and
/// listed in release-plugins.tsv with no pin. The C witness is pinned under `c_witness`, not `products`.
#[test]
fn every_registered_plugin_is_a_pinned_product_or_the_c_witness() {
    let registered = declares_keys(REGISTRY, "plugins", "plugins.yaml");
    let pinned = declares_keys(PINS, "products", "scripts/ci-product-pins.json");
    let doc: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(PINS).expect("ci-product-pins.json parses");
    let witness = doc
        .at("c_witness")
        .at("repo")
        .as_str()
        .expect("ci-product-pins.json names its c_witness repo")
        .to_string();
    let missing: Vec<&String> = registered
        .keys()
        .filter(|repo| !pinned.contains_key(*repo) && **repo != witness)
        .collect();
    assert!(
        missing.is_empty(),
        "plugins.yaml registers plugins that ci-product-pins.json does not pin as products (busbar-release \
         refuses to build them): {missing:?}"
    );
}
