// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shipped catalog (`providers.yaml`) judged against the planes the default distribution links.
//! Every entry states a `protocol` word; exactly one linked plane declares that word; the entry passes
//! that plane's provider schema (the plane-owned keys, so no entry carries a `type`, `plane` or `kind`
//! key); every destination is https; no entry states a credential or a consent key; the llm section
//! still holds every name of the v1.5.5 file, read from the backcompat corpus.
//!
//! This replaces the boot-time judgement of entries no registration references: the catalog is judged
//! once, here, against the planes the distribution links.

use busbar_contract::json::SchemaCheck;
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Map, Value};
use busbar_kernel::config::providers::{judge_catalog_file, LibraryPlane, CORE_PROVIDER_KEYS};

const CATALOG: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../providers.yaml");
const V155: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/busbar-migrate/corpus/1.5.5/shipped_sample/providers.yaml"
);

fn read(path: &str) -> Map {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    // A repeated name is refused by the read itself: names are unique.
    let doc: Value =
        busbar_contract::yaml::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}"));
    doc.as_object()
        .unwrap_or_else(|| panic!("{path} is a map of entries"))
        .clone()
}

fn destination<'a>(entry: &'a Map) -> Option<&'a str> {
    entry
        .get(&"base_url")
        .or_else(|| entry.get(&"url"))
        .and_then(|v| v.as_str())
}

#[test]
fn every_shipped_entry_is_judged_by_the_one_linked_plane_declaring_its_word() {
    let catalog = read(CATALOG);
    let planes = crate::dist_root_install::provider_planes();
    // A plane's D_PROVIDER_SCHEMA is the JSON Schema of the provider keys it owns, read as boot
    // reads it (`busbar_kernel::off_path::plane_provider_catalog`): each entry's projection (its
    // keys core does not own) must pass the schema of the one plane declaring its word.
    let schemas: Vec<SchemaCheck> = planes
        .iter()
        .map(|plane| {
            SchemaCheck::new(plane.schema.as_bytes())
                .unwrap_or_else(|e| panic!("{} states its provider schema: {e}", plane.instance))
        })
        .collect();
    let words: Vec<Vec<&str>> = planes
        .iter()
        .map(|plane| plane.dialects.iter().map(String::as_str).collect())
        .collect();
    let admitted: Vec<LibraryPlane<'_>> = planes
        .iter()
        .zip(&words)
        .map(|(plane, words)| LibraryPlane {
            block: plane.instance.as_str(),
            dialects: words.as_slice(),
            schema: None,
        })
        .collect();

    for (name, entry) in catalog.iter() {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        let word = entry
            .get(&"protocol")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("`{name}` states no protocol"));
        let owners: Vec<usize> = admitted
            .iter()
            .enumerate()
            .filter(|(_, plane)| plane.dialects.contains(&word))
            .map(|(at, _)| at)
            .collect();
        assert_eq!(
            owners.len(),
            1,
            "`{name}`: protocol `{word}` must be declared by exactly one linked plane"
        );
        let mut projection = Map::new();
        for (key, value) in entry.iter() {
            if !CORE_PROVIDER_KEYS.contains(&key) {
                projection.insert(key, value.clone());
            }
        }
        let projection = Value::from(projection).to_string();
        if let Err((pointer, keyword)) = schemas[owners[0]].validation_paths(projection.as_bytes())
        {
            panic!(
                "`{name}`{pointer}: the schema of the plane declaring `{word}` refuses it ({keyword})"
            );
        }
        if let Some(destination) = destination(entry) {
            assert!(
                destination.starts_with("https://"),
                "`{name}`: destination must be https"
            );
        }
    }

    judge_catalog_file("providers.yaml", &catalog)
        .expect("no entry states a credential or a consent key");
}

#[test]
fn the_llm_section_still_holds_every_name_of_the_v1_5_5_file() {
    let shipped = read(CATALOG);
    let before = read(V155);
    assert!(!before.is_empty(), "the 1.5.5 corpus file states entries");
    let missing: Vec<&str> = before
        .iter()
        .map(|(name, _)| name)
        .filter(|name| shipped.get(name).is_none())
        .collect();
    assert!(missing.is_empty(), "names dropped since 1.5.5: {missing:?}");
}
