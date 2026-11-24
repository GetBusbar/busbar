// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PV-12: the `library` member of `GET /config` projects the generation's connection library, one
//! row per entry with its protocol word and its references, without a credential reference and
//! without any plane vocabulary.

use std::collections::HashMap;

use busbar_kernel::config::library_view::{LibraryJoin, LibraryView};
use busbar_kernel::config::providers::{ProviderDef, ProviderDeploy, ResolvedProvider};

use super::service::library_entry_views;

const REFERENCE_SLOT: &str = "LIBRARY_VIEW_REFERENCE_SENTINEL";

fn def(yaml: &str) -> ProviderDef {
    busbar_contract::yaml::from_str(yaml).expect("a catalog entry")
}

fn deployed(def: &ProviderDef, yaml: &str) -> ResolvedProvider {
    let deploy: ProviderDeploy = busbar_contract::yaml::from_str(yaml).expect("a deployment");
    ResolvedProvider::merge(def, &deploy)
}

/// One entry per stub plane: `a-inline` (proto-a, declared by `stub-a`) states its key as a
/// reference and is named by two registrations; `b-instance` (proto-b, declared by `stub-b`) names
/// the configured auth instance `vault-auth` and one registration; `c-shipped` (proto-a) is in the
/// catalog only and named by none.
fn library() -> LibraryView {
    let proto_a = def("protocol: proto-a\nbase_url: https://user:pw@a.example.com:8443/v1?k=1\n");
    let proto_b = def("protocol: proto-b\nbase_url: https://b.example.com/v2\n");
    let reference =
        format!("api_key: {{ module: fixture-source, settings: {{ slot: {REFERENCE_SLOT} }} }}\n");
    let mut providers = HashMap::new();
    providers.insert("a-inline".to_owned(), deployed(&proto_a, &reference));
    providers.insert(
        "b-instance".to_owned(),
        deployed(&proto_b, &format!("{reference}auth: vault-auth\n")),
    );
    let mut view = LibraryView::of_deployed(
        &providers,
        |name| name == "vault-auth",
        &busbar_kernel::config::min3::InsecureTransportMap::new(),
    );
    let mut catalog = HashMap::new();
    catalog.insert("c-shipped".to_owned(), proto_a);
    view.add_shipped(&catalog);
    let owned = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(left, right)| ((*left).to_owned(), (*right).to_owned()))
            .collect()
    };
    view.join(&LibraryJoin {
        planes: vec![
            ("stub-a".to_owned(), vec!["proto-a".to_owned()]),
            ("stub-b".to_owned(), vec!["proto-b".to_owned()]),
        ],
        references: owned(&[
            ("stub-a/upstreams/one", "a-inline"),
            ("stub-a/upstreams/two", "a-inline"),
            ("stub-b/upstreams/three", "b-instance"),
        ]),
    });
    view
}

#[test]
fn test_library_view_lists_each_entry_with_protocol_references_deployed_and_credential_binding() {
    let rows = busbar_contract::json::to_value(&library_entry_views(&library())).unwrap();
    assert_eq!(
        rows,
        busbar_contract::json::json!([
            {"name": "a-inline", "protocol": "proto-a", "deployed": true,
             "credential": {"binding": "inline"}, "allow_private": false,
             "insecure_transport": null, "host": "https://a.example.com",
             "references": {"count": 2,
                            "paths": ["stub-a/upstreams/one", "stub-a/upstreams/two"]}},
            {"name": "b-instance", "protocol": "proto-b", "deployed": true,
             "credential": {"binding": "instance", "instance": "vault-auth"}, "allow_private": false,
             "insecure_transport": null, "host": "https://b.example.com",
             "references": {"count": 1, "paths": ["stub-b/upstreams/three"]}},
            {"name": "c-shipped", "protocol": "proto-a", "deployed": false,
             "credential": {"binding": "none"}, "allow_private": false,
             "insecure_transport": null, "host": "https://a.example.com",
             "references": {"count": 0, "paths": []}},
        ])
    );
}

#[test]
fn test_library_view_body_holds_no_reference_no_plane_word_and_no_model_count() {
    let rows = library_entry_views(&library());
    assert_eq!(rows.len(), 3, "one row per library entry");
    let body = busbar_contract::json::to_string(&rows).unwrap();
    assert!(!body.contains(REFERENCE_SLOT), "{body}");
    assert!(!body.contains("fixture-source"), "{body}");
    assert!(!body.contains("model_count"), "{body}");
    assert!(!body.contains("\"plane\""), "{body}");
}
